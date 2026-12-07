-- Mój Domownik – baza w Supabase
-- Wklej całość w Supabase → SQL Editor → New query → Run (jednorazowo).
-- Dane domu (zadania, pokoje, historia) leżą w households.data.
-- Dostęp mają tylko zalogowani członkowie danego domu (Row Level Security).

create table if not exists public.households (
  id          uuid primary key default gen_random_uuid(),
  name        text not null default 'Mój dom',
  data        jsonb,
  updated_at  timestamptz not null default now(),
  updated_by  uuid references auth.users(id)
);

create table if not exists public.members (
  household_id uuid not null references public.households(id) on delete cascade,
  user_id      uuid not null references auth.users(id) on delete cascade,
  name         text,
  created_at   timestamptz not null default now(),
  primary key (household_id, user_id)
);

create table if not exists public.invites (
  code          text primary key,
  household_id  uuid not null references public.households(id) on delete cascade,
  created_by    uuid not null references auth.users(id),
  expires_at    timestamptz not null default now() + interval '7 days',
  used_by       uuid references auth.users(id),
  used_at       timestamptz
);

alter table public.households enable row level security;
alter table public.members    enable row level security;
alter table public.invites    enable row level security;

-- czy zalogowana osoba należy do domu
create or replace function public.is_member(h uuid)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from members where household_id = h and user_id = auth.uid());
$$;

-- households: czytać i zapisywać mogą tylko członkowie
drop policy if exists "czlonkowie czytaja dom" on public.households;
create policy "czlonkowie czytaja dom" on public.households
  for select to authenticated using (public.is_member(id));
drop policy if exists "czlonkowie zapisuja dom" on public.households;
create policy "czlonkowie zapisuja dom" on public.households
  for update to authenticated using (public.is_member(id)) with check (public.is_member(id));

-- members: widzisz domowników swojego domu, zmieniasz tylko swoje imię
drop policy if exists "widac domownikow" on public.members;
create policy "widac domownikow" on public.members
  for select to authenticated using (public.is_member(household_id));
drop policy if exists "zmiana swojego imienia" on public.members;
create policy "zmiana swojego imienia" on public.members
  for update to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());

-- invites: członkowie tworzą i widzą zaproszenia do swojego domu
drop policy if exists "widac zaproszenia" on public.invites;
create policy "widac zaproszenia" on public.invites
  for select to authenticated using (public.is_member(household_id));
drop policy if exists "tworzenie zaproszen" on public.invites;
create policy "tworzenie zaproszen" on public.invites
  for insert to authenticated with check (public.is_member(household_id) and created_by = auth.uid());
drop policy if exists "usuwanie zaproszen" on public.invites;
create policy "usuwanie zaproszen" on public.invites
  for delete to authenticated using (public.is_member(household_id));

-- nowy dom (pierwsze logowanie): tworzy dom i dopisuje Cię jako członka
create or replace function public.create_household(p_name text, p_data jsonb, p_member_name text)
returns uuid language plpgsql security definer set search_path = public as $$
declare h uuid;
begin
  if auth.uid() is null then raise exception 'Musisz być zalogowana'; end if;
  insert into households (name, data, updated_by) values (coalesce(p_name, 'Mój dom'), p_data, auth.uid())
    returning id into h;
  insert into members (household_id, user_id, name) values (h, auth.uid(), p_member_name);
  return h;
end $$;

-- przyjęcie zaproszenia (kod jednorazowy, ważny 7 dni)
create or replace function public.accept_invite(p_code text, p_member_name text)
returns uuid language plpgsql security definer set search_path = public as $$
declare inv invites%rowtype;
begin
  if auth.uid() is null then raise exception 'Musisz być zalogowana'; end if;
  select * into inv from invites where code = p_code for update;
  if not found then raise exception 'Nie ma takiego zaproszenia'; end if;
  if inv.used_by is not null and inv.used_by <> auth.uid() then raise exception 'To zaproszenie zostało już użyte'; end if;
  if inv.expires_at < now() then raise exception 'Zaproszenie wygasło'; end if;
  insert into members (household_id, user_id, name) values (inv.household_id, auth.uid(), p_member_name)
    on conflict (household_id, user_id) do nothing;
  update invites set used_by = auth.uid(), used_at = now() where code = p_code;
  return inv.household_id;
end $$;

revoke all on function public.create_household(text, jsonb, text) from public, anon;
revoke all on function public.accept_invite(text, text) from public, anon;
grant execute on function public.create_household(text, jsonb, text) to authenticated;
grant execute on function public.accept_invite(text, text) to authenticated;
grant execute on function public.is_member(uuid) to authenticated;

-- zmiany na żywo (druga osoba odhacza → u Ciebie od razu widać)
do $$ begin
  alter publication supabase_realtime add table public.households;
exception when duplicate_object then null; end $$;
