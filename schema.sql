-- 1. Enable UUID extension
create extension if not exists "uuid-ossp";

-- 2. Profiles Table (Extends Supabase Auth)
create table public.profiles (
  id uuid references auth.users on delete cascade primary key,
  full_name text not null,
  email text not null,
  phone text,
  role text not null default 'investor' check (role in ('investor', 'admin')),
  kyc_status text not null default 'pending' check (kyc_status in ('pending', 'verified', 'rejected')),
  nda_accepted_at timestamptz,
  created_at timestamptz not null default now()
);

-- 3. Vault Investments Table (Confidential Allocations - Zero Project Exposure)
create table public.vault_investments (
  id uuid default uuid_generate_v4() primary key,
  vault_ref text unique not null,
  investor_id uuid references public.profiles(id) on delete restrict not null,
  principal_php numeric(14,2) not null check (principal_php >= 5000),
  duration_months integer not null check (duration_months >= 1 and duration_months <= 60),
  monthly_rate_pct numeric(5,2) not null check (monthly_rate_pct >= 0),
  gross_interest_php numeric(14,2) not null,
  withholding_tax_php numeric(14,2) not null default 0,
  net_payout_php numeric(14,2) not null,
  payment_method text not null,
  payment_reference text not null,
  receipt_path text,
  status text not null default 'pending_verification' check (
    status in ('pending_verification', 'locked', 'matured', 'disbursed', 'rejected')
  ),
  locked_at timestamptz,
  maturity_date timestamptz,
  disbursed_at timestamptz,
  approved_by uuid references public.profiles(id),
  created_at timestamptz not null default now()
);

-- 4. Immutable Audit Ledger
create table public.audit_logs (
  id uuid default uuid_generate_v4() primary key,
  actor_id uuid references public.profiles(id),
  investment_id uuid references public.vault_investments(id),
  action text not null,
  metadata jsonb default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- 5. Yield Tier Configuration Table
create table public.yield_tiers (
  id serial primary key,
  min_months integer not null,
  max_months integer not null,
  monthly_rate_pct numeric(5,2) not null
);

insert into public.yield_tiers (min_months, max_months, monthly_rate_pct) values
  (3, 5, 1.50),
  (6, 11, 2.00),
  (12, 23, 2.50),
  (24, 60, 3.00);

-- 6. Auto-create Profile on User Sign-up
create or replace function public.handle_new_user()
returns trigger as $$ begin insert into public.profiles (id, full_name, email, phone, nda_accepted_at) values ( new.id, coalesce(new.raw_user_meta_data->>'full_name', 'Investor'), new.email, new.raw_user_meta_data->>'phone', now() ); return new; end; $$ language plpgsql security definer;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

-- 7. Helper Function to Check Admin Role
create or replace function public.is_admin()
returns boolean as $$select exists ( select 1 from public.profiles where id = auth.uid() and role = 'admin' );$$ language sql security definer;

-- 8. Row-Level Security (RLS) Policies
alter table public.profiles enable row level security;
alter table public.vault_investments enable row level security;
alter table public.audit_logs enable row level security;
alter table public.yield_tiers enable row level security;

create policy "Users can view own profile" on public.profiles
  for select using (auth.uid() = id or public.is_admin());

create policy "Users can update own non-role fields" on public.profiles
  for update using (auth.uid() = id)
  with check (auth.uid() = id and role = (select role from public.profiles where id = auth.uid()));

create policy "Admins can update any profile" on public.profiles
  for update using (public.is_admin());

create policy "Investors view own investments; admins view all" on public.vault_investments
  for select using (investor_id = auth.uid() or public.is_admin());

create policy "Investors can submit pending deposits only" on public.vault_investments
  for insert with check (
    investor_id = auth.uid()
    and status = 'pending_verification'
  );

create policy "Only admins can approve, mature, or disburse investments" on public.vault_investments
  for update using (public.is_admin());

create policy "Authenticated users can insert audit logs" on public.audit_logs
  for insert with check (auth.uid() is not null);

create policy "Admins can read all audit logs" on public.audit_logs
  for select using (public.is_admin());

create policy "Anyone authenticated can read yield tiers" on public.yield_tiers
  for select using (auth.uid() is not null);

create policy "Only admins can modify yield tiers" on public.yield_tiers
  for all using (public.is_admin());

-- 9. Private Storage Bucket for Deposit Receipts
insert into storage.buckets (id, name, public)
values ('payment-receipts', 'payment-receipts', false)
on conflict (id) do nothing;

create policy "Investors upload own receipts" on storage.objects
  for insert with check (
    bucket_id = 'payment-receipts'
    and auth.uid()::text = (storage.foldername(name))[1]
  );

create policy "Investors and admins view receipts" on storage.objects
  for select using (
    bucket_id = 'payment-receipts'
    and (auth.uid()::text = (storage.foldername(name))[1] or public.is_admin())
  );

-- 10. Server-Side Yield Enforcement
-- RLS alone only constrains investor_id and status on insert, so a crafted
-- request could post any monthly_rate_pct it liked. This trigger ignores the
-- client-supplied economics and recomputes them from yield_tiers, making the
-- rate, gross interest, withholding tax and net payout authoritative in the
-- database. Insert-only: admin lifecycle updates (lock, mature, disburse)
-- are left untouched.
create or replace function public.enforce_yield_tier()
returns trigger as $$
declare
  tier_rate numeric(5,2);
  wht_rate constant numeric := 0.20;  -- BIR final withholding tax on interest
begin
  select monthly_rate_pct into tier_rate
    from public.yield_tiers
   where new.duration_months between min_months and max_months
   order by min_months
   limit 1;

  if tier_rate is null then
    raise exception 'No yield tier is configured for a % month term', new.duration_months
      using errcode = 'check_violation';
  end if;

  new.monthly_rate_pct    := tier_rate;
  new.gross_interest_php  := round(new.principal_php * (tier_rate / 100) * new.duration_months, 2);
  new.withholding_tax_php := round(new.gross_interest_php * wht_rate, 2);
  new.net_payout_php      := new.principal_php + new.gross_interest_php - new.withholding_tax_php;

  return new;
end;
$$ language plpgsql security definer set search_path = public, pg_temp;

create trigger enforce_yield_tier_before_insert
  before insert on public.vault_investments
  for each row execute function public.enforce_yield_tier();

-- 11. Close the KYC Self-Approval Gap
-- Section 8's "Users can update own non-role fields" pins role but leaves
-- kyc_status writable by the row's owner, so an investor could PATCH their
-- own profile to kyc_status = 'verified' straight through the REST API and
-- bypass the admin KYC review entirely. Recreate the policy so KYC standing
-- is pinned the same way role is. Admins are unaffected: their separate
-- "Admins can update any profile" policy is OR'd in alongside this one.
drop policy if exists "Users can update own non-role fields" on public.profiles;

create policy "Users can update own non-role fields" on public.profiles
  for update using (auth.uid() = id)
  with check (
    auth.uid() = id
    and role = (select role from public.profiles where id = auth.uid())
    and kyc_status = (select kyc_status from public.profiles where id = auth.uid())
  );

-- 12. Audit Ledger Indexes
-- audit_logs is append-only and grows without bound -- RECEIPT_VIEWED alone
-- adds a row every time an admin opens a receipt. The ledger viewer always
-- sorts newest-first, either across the whole table or within one category
-- of action, so index both shapes. The composite also serves plain lookups
-- on action, which makes a separate index on that column redundant.
create index if not exists audit_logs_created_at_idx
  on public.audit_logs (created_at desc);

create index if not exists audit_logs_action_created_at_idx
  on public.audit_logs (action, created_at desc);

-- 13. Failure Lookup Index
-- The ledger viewer's Failures filter matches on a trailing wildcard
-- (action like '%FAILED'), which no ordinary btree index on action can
-- serve. A partial index carrying the same predicate does: it holds only
-- the failure rows, already ordered newest-first, so the query reads them
-- directly instead of walking the whole ledger discarding successes.
create index if not exists audit_logs_failures_idx
  on public.audit_logs (created_at desc)
  where action like '%FAILED';

-- 14. Rejection Reason
-- A rejected deposit told the investor nothing: the reason lived only in
-- audit_logs, which investors cannot read. Keep it on the investment itself
-- so the existing "investors view own investments" policy carries it to the
-- person it concerns. The audit ledger still records its own copy, which
-- stays immutable even if this column is later edited.
alter table public.vault_investments
  add column if not exists rejection_reason text;

-- A reason may only exist on a rejected deposit, so it cannot linger if the
-- allocation is ever moved back to another status.
alter table public.vault_investments
  drop constraint if exists vault_investments_rejection_reason_check;

alter table public.vault_investments
  add constraint vault_investments_rejection_reason_check
  check (rejection_reason is null or status = 'rejected');

-- 15. Function Hardening
-- Supabase's linter flags two things about the SECURITY DEFINER functions
-- above: a mutable search_path, and that all of them are reachable over the
-- REST API at /rest/v1/rpc/. Pin the search_path on the two that lack it
-- (enforce_yield_tier already sets its own), and take EXECUTE away from the
-- API roles for the two trigger functions, which Postgres refuses to call
-- directly in any case. Triggers keep firing: EXECUTE on a trigger function
-- is checked when the trigger is created, not each time it runs.
alter function public.handle_new_user() set search_path = public, pg_temp;
alter function public.is_admin() set search_path = public, pg_temp;

-- Revoking from anon and authenticated alone changes nothing: Postgres
-- grants EXECUTE to PUBLIC by default, and that grant is what the API roles
-- are actually using. PUBLIC has to be named for the revoke to bite.
revoke execute on function public.handle_new_user() from public, anon, authenticated;
revoke execute on function public.enforce_yield_tier() from public, anon, authenticated;

-- is_admin KEEPS its EXECUTE grant on purpose. Row-level security policies
-- are evaluated with the privileges of the role running the query, so the
-- policies in sections 8 and 11 that call it would fail with "permission
-- denied for function is_admin" for every admin if it were revoked here.

-- 16. Support Desk
-- One thread per investor, carried live to the owner's portal by Realtime.
-- An admin message is a row in that investor's thread with sender = 'admin',
-- so there is no second table and no pairing to keep straight.
create table if not exists public.support_messages (
  id uuid default uuid_generate_v4() primary key,
  investor_id uuid references public.profiles(id) on delete cascade not null,
  sender text not null check (sender in ('investor', 'admin')),
  body text not null check (length(btrim(body)) between 1 and 2000),
  read_at timestamptz,
  created_at timestamptz not null default now()
);

alter table public.support_messages enable row level security;

drop policy if exists "Read own support thread; admins read all" on public.support_messages;
create policy "Read own support thread; admins read all" on public.support_messages
  for select using (investor_id = auth.uid() or public.is_admin());

-- An investor may only post into their own thread, and only as themselves:
-- without the sender check they could post a message that renders as support.
drop policy if exists "Investors write their own thread" on public.support_messages;
create policy "Investors write their own thread" on public.support_messages
  for insert with check (investor_id = auth.uid() and sender = 'investor');

drop policy if exists "Admins reply to any thread" on public.support_messages;
create policy "Admins reply to any thread" on public.support_messages
  for insert with check (public.is_admin() and sender = 'admin');

drop policy if exists "Mark support messages read" on public.support_messages;
create policy "Mark support messages read" on public.support_messages
  for update using (investor_id = auth.uid() or public.is_admin())
  with check (investor_id = auth.uid() or public.is_admin());

-- The update policy exists so either side can set read_at. Everything else
-- about a message is history: this keeps the thread an honest record rather
-- than something either party can rewrite after the fact.
create or replace function public.support_message_is_append_only()
returns trigger as $$
begin
  if new.investor_id is distinct from old.investor_id
     or new.sender  is distinct from old.sender
     or new.body    is distinct from old.body
     or new.created_at is distinct from old.created_at then
    raise exception 'Only read_at may be changed on a support message'
      using errcode = 'check_violation';
  end if;
  return new;
end;
$$ language plpgsql security definer set search_path = public, pg_temp;

drop trigger if exists support_message_append_only on public.support_messages;
create trigger support_message_append_only
  before update on public.support_messages
  for each row execute function public.support_message_is_append_only();

revoke execute on function public.support_message_is_append_only()
  from public, anon, authenticated;

create index if not exists support_messages_thread_idx
  on public.support_messages (investor_id, created_at desc);

-- Carry inserts to subscribed clients. Realtime applies the policies above,
-- so an investor is only ever sent their own thread.
do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables
                      where pubname = 'supabase_realtime'
                        and schemaname = 'public'
                        and tablename = 'support_messages')
  then
    alter publication supabase_realtime add table public.support_messages;
  end if;
end $$;

-- 17. Identity Documents
-- With email confirmation turned off, the only thing standing between a
-- stranger and a locked allocation is the KYC review. Give that review
-- something to look at: one government ID per investor, in a private
-- bucket, readable by its owner and by admins and nobody else.
alter table public.profiles
  add column if not exists id_document_path text,
  add column if not exists id_document_uploaded_at timestamptz;

-- Section 11 pins role and kyc_status on an investor's own update, so an
-- investor can record their own document here but still cannot pass their
-- own KYC by doing it.
insert into storage.buckets (id, name, public)
values ('kyc-documents', 'kyc-documents', false)
on conflict (id) do nothing;

drop policy if exists "Investors upload own ID document" on storage.objects;
create policy "Investors upload own ID document" on storage.objects
  for insert with check (
    bucket_id = 'kyc-documents'
    and auth.uid()::text = (storage.foldername(name))[1]
  );

drop policy if exists "Investors and admins view ID documents" on storage.objects;
create policy "Investors and admins view ID documents" on storage.objects
  for select using (
    bucket_id = 'kyc-documents'
    and (auth.uid()::text = (storage.foldername(name))[1] or public.is_admin())
  );

-- Re-uploading writes a new timestamped object rather than overwriting, so
-- the document an admin saw when they approved is never silently replaced.
drop policy if exists "Investors replace own ID document" on storage.objects;
create policy "Investors replace own ID document" on storage.objects
  for update using (
    bucket_id = 'kyc-documents'
    and auth.uid()::text = (storage.foldername(name))[1]
  );

-- 18. Withdrawal Requests
-- Disbursement was admin-initiated with no way for an investor to ask. This
-- is the request, and like the yield figures the money is not the client's
-- to state: the trigger reads the payout off the allocation itself.
create table if not exists public.withdrawal_requests (
  id uuid default uuid_generate_v4() primary key,
  investment_id uuid references public.vault_investments(id) on delete cascade not null,
  investor_id uuid references public.profiles(id) on delete restrict not null,
  amount_php numeric(14,2) not null default 0,
  payout_method text not null,
  payout_reference text not null,
  is_early boolean not null default false,
  status text not null default 'pending' check (status in ('pending', 'approved', 'declined')),
  decided_by uuid references public.profiles(id),
  decided_at timestamptz,
  decline_reason text,
  created_at timestamptz not null default now()
);

-- One open request per allocation, so a refresh cannot queue two payouts.
create unique index if not exists withdrawal_requests_one_pending_idx
  on public.withdrawal_requests (investment_id) where status = 'pending';

create index if not exists withdrawal_requests_status_idx
  on public.withdrawal_requests (status, created_at desc);

alter table public.withdrawal_requests enable row level security;

drop policy if exists "Investors see own withdrawals; admins see all" on public.withdrawal_requests;
create policy "Investors see own withdrawals; admins see all" on public.withdrawal_requests
  for select using (investor_id = auth.uid() or public.is_admin());

drop policy if exists "Investors request their own withdrawals" on public.withdrawal_requests;
create policy "Investors request their own withdrawals" on public.withdrawal_requests
  for insert with check (investor_id = auth.uid());

drop policy if exists "Only admins decide withdrawals" on public.withdrawal_requests;
create policy "Only admins decide withdrawals" on public.withdrawal_requests
  for update using (public.is_admin());

-- The amount, the early flag and the opening status all come from the
-- allocation, not from the request. An allocation that is still pending
-- verification, already disbursed or rejected cannot be withdrawn at all.
create or replace function public.enforce_withdrawal_request()
returns trigger as $$
declare
  inv public.vault_investments%rowtype;
begin
  select * into inv from public.vault_investments where id = new.investment_id;

  if inv.id is null then
    raise exception 'No such allocation' using errcode = 'check_violation';
  end if;
  if inv.investor_id is distinct from new.investor_id then
    raise exception 'That allocation belongs to another investor' using errcode = 'check_violation';
  end if;
  if inv.status not in ('locked', 'matured') then
    raise exception 'A % allocation cannot be withdrawn', inv.status using errcode = 'check_violation';
  end if;

  new.amount_php    := inv.net_payout_php;
  new.is_early      := (inv.maturity_date is not null and inv.maturity_date > now());
  new.status        := 'pending';
  new.decided_by    := null;
  new.decided_at    := null;
  new.decline_reason := null;
  return new;
end;
$$ language plpgsql security definer set search_path = public, pg_temp;

drop trigger if exists enforce_withdrawal_request_before_insert on public.withdrawal_requests;
create trigger enforce_withdrawal_request_before_insert
  before insert on public.withdrawal_requests
  for each row execute function public.enforce_withdrawal_request();

-- Approving a withdrawal is what disburses the allocation, in the same
-- transaction, so the two can never disagree.
create or replace function public.apply_withdrawal_decision()
returns trigger as $$
begin
  if new.status is distinct from old.status and new.status in ('approved', 'declined') then
    new.decided_at := coalesce(new.decided_at, now());
  end if;
  if new.status = 'approved' and old.status is distinct from 'approved' then
    update public.vault_investments
       set status = 'disbursed', disbursed_at = now()
     where id = new.investment_id;
  end if;
  return new;
end;
$$ language plpgsql security definer set search_path = public, pg_temp;

drop trigger if exists apply_withdrawal_decision_before_update on public.withdrawal_requests;
create trigger apply_withdrawal_decision_before_update
  before update on public.withdrawal_requests
  for each row execute function public.apply_withdrawal_decision();

revoke execute on function public.enforce_withdrawal_request() from public, anon, authenticated;
revoke execute on function public.apply_withdrawal_decision() from public, anon, authenticated;
