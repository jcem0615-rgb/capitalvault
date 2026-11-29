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
