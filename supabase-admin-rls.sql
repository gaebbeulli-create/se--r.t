-- SE글로벌 렌탈: 관리자 권한을 브라우저가 아니라 DB(RLS)에서 막는 설정
-- 실행 위치: Supabase 대시보드 → SQL Editor → New query → 전체 붙여넣기 → Run
-- 여러 번 실행해도 결과가 같다.
--
-- 주의: 아래 6개 테이블과 vehicle-images 버킷에 이미 있던 정책은 모두 지우고 새로 만든다.

-- 1. 관리자 목록 -------------------------------------------------------------
create table if not exists public.admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.admins enable row level security;

drop policy if exists "admins_select_own" on public.admins;
create policy "admins_select_own" on public.admins
  for select to authenticated
  using (user_id = (select auth.uid()));
-- insert/update/delete 정책은 일부러 만들지 않는다. 관리자 추가는 SQL Editor에서만 한다.

revoke all on public.admins from anon, authenticated;
grant select on public.admins to authenticated;

-- 2. 기존 정책 정리 ----------------------------------------------------------
do $$
declare p record;
begin
  for p in
    select schemaname, tablename, policyname from pg_policies
    where schemaname = 'public'
      and tablename in ('vehicles','products','options','partners','site_config','consult_requests')
  loop
    execute format('drop policy %I on %I.%I', p.policyname, p.schemaname, p.tablename);
  end loop;

  for p in
    select policyname from pg_policies
    where schemaname = 'storage' and tablename = 'objects'
      and (coalesce(qual,'') like '%vehicle-images%' or coalesce(with_check,'') like '%vehicle-images%')
  loop
    execute format('drop policy %I on storage.objects', p.policyname);
  end loop;
end $$;

-- 3. 공개 조회 + 관리자만 쓰기 ----------------------------------------------
do $$
declare t text;
begin
  foreach t in array array['vehicles','products','options','partners','site_config']
  loop
    execute format('alter table public.%I enable row level security', t);
    execute format('grant select on public.%I to anon, authenticated', t);
    execute format('grant insert, update, delete on public.%I to authenticated', t);

    execute format($f$create policy %I on public.%I for select to anon, authenticated using (true)$f$,
                   t || '_public_read', t);
    execute format($f$create policy %I on public.%I for insert to authenticated
                      with check (exists (select 1 from public.admins a where a.user_id = (select auth.uid())))$f$,
                   t || '_admin_insert', t);
    execute format($f$create policy %I on public.%I for update to authenticated
                      using (exists (select 1 from public.admins a where a.user_id = (select auth.uid())))
                      with check (exists (select 1 from public.admins a where a.user_id = (select auth.uid())))$f$,
                   t || '_admin_update', t);
    execute format($f$create policy %I on public.%I for delete to authenticated
                      using (exists (select 1 from public.admins a where a.user_id = (select auth.uid())))$f$,
                   t || '_admin_delete', t);
  end loop;
end $$;

-- 4. 상담 신청: 누구나 등록, 관리자만 조회·수정·삭제 --------------------------
alter table public.consult_requests enable row level security;
grant insert on public.consult_requests to anon, authenticated;
grant select, update, delete on public.consult_requests to authenticated;
revoke select, update, delete on public.consult_requests from anon;

create policy "consult_requests_public_insert" on public.consult_requests
  for insert to anon, authenticated
  with check (true);
create policy "consult_requests_admin_select" on public.consult_requests
  for select to authenticated
  using (exists (select 1 from public.admins a where a.user_id = (select auth.uid())));
create policy "consult_requests_admin_update" on public.consult_requests
  for update to authenticated
  using (exists (select 1 from public.admins a where a.user_id = (select auth.uid())))
  with check (exists (select 1 from public.admins a where a.user_id = (select auth.uid())));
create policy "consult_requests_admin_delete" on public.consult_requests
  for delete to authenticated
  using (exists (select 1 from public.admins a where a.user_id = (select auth.uid())));

-- 5. 이미지 버킷: 누구나 보기, 관리자만 올리기·바꾸기·지우기 ------------------
create policy "vehicle_images_public_read" on storage.objects
  for select to anon, authenticated
  using (bucket_id = 'vehicle-images');
create policy "vehicle_images_admin_insert" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'vehicle-images'
              and exists (select 1 from public.admins a where a.user_id = (select auth.uid())));
create policy "vehicle_images_admin_update" on storage.objects
  for update to authenticated
  using (bucket_id = 'vehicle-images'
         and exists (select 1 from public.admins a where a.user_id = (select auth.uid())))
  with check (bucket_id = 'vehicle-images'
              and exists (select 1 from public.admins a where a.user_id = (select auth.uid())));
create policy "vehicle_images_admin_delete" on storage.objects
  for delete to authenticated
  using (bucket_id = 'vehicle-images'
         and exists (select 1 from public.admins a where a.user_id = (select auth.uid())));

-- 6. 관리자 등록 -------------------------------------------------------------
-- 먼저 대시보드 → Authentication → Users → Add user 로 관리자 계정을 만든다.
-- 그다음 아래 한 줄의 이메일을 그 계정 이메일로 바꿔서 따로 실행한다.
--
-- insert into public.admins (user_id)
--   select id from auth.users where email = '관리자이메일@example.com'
--   on conflict do nothing;
