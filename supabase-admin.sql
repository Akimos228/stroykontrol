begin;

create table if not exists public.stroy_editors (
  user_id uuid primary key references auth.users(id) on delete cascade
);
create table if not exists public.stroy_stage_requests (
  id uuid primary key default gen_random_uuid(),
  requester uuid references auth.users(id) on delete set null,
  name text not null check (char_length(name) between 1 and 150),
  work text not null check (char_length(work) <= 1000),
  start_date date not null,
  created_at timestamptz not null default now()
);
alter table public.stroy_editors enable row level security;
alter table public.stroy_stage_requests enable row level security;
revoke all on public.stroy_editors, public.stroy_stage_requests from anon, authenticated;

create or replace function public.stroy_access() returns text
language sql stable security definer set search_path = '' as $$
  select case when auth.uid() = '1197e338-17dd-4264-a94c-d603a8ddf3e1'::uuid then 'admin'
    when exists (select 1 from public.stroy_editors where user_id = auth.uid()) then 'editor'
    else 'viewer' end
$$;

create or replace function public.stroy_admin_panel() returns jsonb
language plpgsql stable security definer set search_path = '' as $$
begin
  if public.stroy_access() <> 'admin' then raise exception 'Только для администратора' using errcode='42501'; end if;
  return jsonb_build_object(
    'users', coalesce((select jsonb_agg(jsonb_build_object('id',u.id,'email',u.email,'editor',e.user_id is not null) order by u.email)
      from auth.users u left join public.stroy_editors e on e.user_id=u.id
      where u.id <> auth.uid() and u.email is not null), '[]'::jsonb),
    'requests', coalesce((select jsonb_agg(to_jsonb(r) || jsonb_build_object('email',u.email) order by r.created_at)
      from public.stroy_stage_requests r left join auth.users u on u.id=r.requester), '[]'::jsonb));
end;
$$;

create or replace function public.stroy_set_editor(target uuid, enabled boolean) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if public.stroy_access() <> 'admin' then raise exception 'Только для администратора' using errcode='42501'; end if;
  if enabled then insert into public.stroy_editors values (target) on conflict do nothing;
  else delete from public.stroy_editors where user_id=target; end if;
end;
$$;

create or replace function public.stroy_request_stage(stage_name text, stage_work text, stage_start date) returns void
language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then raise exception 'Нужно войти' using errcode='42501'; end if;
  insert into public.stroy_stage_requests(requester,name,work,start_date)
    values (auth.uid(), btrim(stage_name), btrim(stage_work), stage_start);
end;
$$;

create or replace function public.stroy_decide_stage(request_id uuid, approved boolean) returns void
language plpgsql security definer set search_path = '' as $$
declare req public.stroy_stage_requests%rowtype;
begin
  if public.stroy_access() <> 'admin' then raise exception 'Только для администратора' using errcode='42501'; end if;
  delete from public.stroy_stage_requests where id=request_id returning * into req;
  if not found then raise exception 'Заявка уже обработана'; end if;
  if approved then
    update public.project_data set data=jsonb_set(data::jsonb, '{stages}',
      (data::jsonb->'stages') || jsonb_build_array(jsonb_build_object('id',req.id::text,'name',req.name,'work',req.work,'start',req.start_date))),
      updated_at=now() where id=1;
    if not found then raise exception 'Данные проекта недоступны'; end if;
  end if;
end;
$$;

create or replace function public.stroy_guard_project() returns trigger
language plpgsql set search_path = '' as $$
begin
  if auth.uid() is null or public.stroy_access()='admin' then return new; end if;
  if jsonb_typeof(new.data::jsonb->'stages') is distinct from 'array' or jsonb_typeof(new.data::jsonb->'items') is distinct from 'array' then
    raise exception 'Некорректные данные проекта' using errcode='22023';
  end if;
  if exists (select 1 from jsonb_array_elements(new.data::jsonb->'stages') n
    where not exists (select 1 from jsonb_array_elements(old.data::jsonb->'stages') o where o->>'id'=n->>'id')) then
    raise exception 'Новый этап должен одобрить администратор' using errcode='42501';
  end if;
  if exists (select 1 from jsonb_array_elements(old.data::jsonb->'stages') o
    where not exists (select 1 from jsonb_array_elements(new.data::jsonb->'stages') n
      where n->>'id'=o->>'id' and (n->'completedAt') is not distinct from (o->'completedAt'))) then
    raise exception 'Удалять, завершать и возвращать этапы в работу может только администратор' using errcode='42501';
  end if;
  if exists (select 1 from jsonb_array_elements(old.data::jsonb->'items') o
    where not exists (select 1 from jsonb_array_elements(new.data::jsonb->'items') n where n->>'batch'=o->>'batch')) then
    raise exception 'Удалять поставки может только администратор' using errcode='42501';
  end if;
  if exists (select 1 from jsonb_array_elements(new.data::jsonb->'items') n
    where n->>'stage' is not null and not exists (select 1 from jsonb_array_elements(new.data::jsonb->'stages') s where s->>'id'=n->>'stage')) then
    raise exception 'Сначала перенесите поставки на другой этап' using errcode='23503';
  end if;
  return new;
end;
$$;
drop trigger if exists stroy_guard_project on public.project_data;
create trigger stroy_guard_project before update on public.project_data for each row execute function public.stroy_guard_project();

drop policy if exists "Signed-in users can insert project data" on public.project_data;
drop policy if exists "Signed-in users can update project data" on public.project_data;
drop policy if exists "Signed-in users can delete project data" on public.project_data;
drop policy if exists stroy_admin_insert on public.project_data;
drop policy if exists stroy_editor_update on public.project_data;
create policy stroy_admin_insert on public.project_data for insert to authenticated with check (public.stroy_access()='admin');
create policy stroy_editor_update on public.project_data for update to authenticated
  using (public.stroy_access() in ('admin','editor')) with check (public.stroy_access() in ('admin','editor'));

drop policy if exists "Signed-in users can upload passport files" on storage.objects;
drop policy if exists "Signed-in users can update passport files" on storage.objects;
drop policy if exists "Signed-in users can delete passport files" on storage.objects;
drop policy if exists stroy_passport_insert on storage.objects;
drop policy if exists stroy_passport_update on storage.objects;
drop policy if exists stroy_passport_delete on storage.objects;
create policy stroy_passport_insert on storage.objects for insert to authenticated
  with check (bucket_id='passport-files' and public.stroy_access() in ('admin','editor'));
create policy stroy_passport_update on storage.objects for update to authenticated
  using (bucket_id='passport-files' and public.stroy_access() in ('admin','editor'))
  with check (bucket_id='passport-files' and public.stroy_access() in ('admin','editor'));
create policy stroy_passport_delete on storage.objects for delete to authenticated
  using (bucket_id='passport-files' and public.stroy_access() in ('admin','editor'));

revoke execute on function public.stroy_access(), public.stroy_admin_panel(), public.stroy_set_editor(uuid,boolean),
  public.stroy_request_stage(text,text,date), public.stroy_decide_stage(uuid,boolean), public.stroy_guard_project() from public, anon, authenticated;
grant execute on function public.stroy_access(), public.stroy_admin_panel(), public.stroy_set_editor(uuid,boolean),
  public.stroy_request_stage(text,text,date), public.stroy_decide_stage(uuid,boolean) to authenticated;
commit;
