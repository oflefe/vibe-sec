create table profiles (
  id uuid primary key,
  user_id uuid not null,
  email text
);

create policy "profiles are public" on profiles for select using (true);
create policy "profiles can insert" on profiles for insert with check (true);

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
