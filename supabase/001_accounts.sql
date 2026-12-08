-- 소리로 시작하는 일본어: 계정 + 진도 저장
-- 공용 Supabase 프로젝트(grxmlgapajpwowoztuwl). 이 앱의 테이블·함수는 sj_ 접두사만 쓴다.
-- 로그인은 영문 아이디 + 비밀번호. 공용 프로젝트는 메일 인증이 켜져 있어 이메일 가입을 못 하므로
-- sj_register 가 auth.users 를 직접 만들고, 로그인 이메일은 아이디에서 계산한다(index.html 의 loginEmail 과 같은 식).
-- Supabase 대시보드 → SQL Editor 에 이 파일 전체를 붙여 넣고 Run.

create extension if not exists pgcrypto with schema extensions;

create table if not exists sj_profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  handle text not null unique,
  nick text not null,
  done int[] not null default '{}',
  cur int not null default 0,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
alter table sj_profiles enable row level security;

-- 자기 행만 읽고 고친다. 만들기·지우기는 함수로만.
drop policy if exists sj_profiles_select on sj_profiles;
create policy sj_profiles_select on sj_profiles for select using (auth.uid() = id);
drop policy if exists sj_profiles_update on sj_profiles;
create policy sj_profiles_update on sj_profiles for update using (auth.uid() = id) with check (auth.uid() = id);
-- 아이디는 바꾸지 못하게
revoke update on sj_profiles from anon, authenticated;
grant select on sj_profiles to authenticated;
grant update (nick, done, cur, updated_at) on sj_profiles to authenticated;

create or replace function sj_valid_id(p text)
returns boolean language sql immutable as $$ select p ~ '^[a-z][a-z0-9]{2,15}$' $$;

create or replace function sj_login_email(p_handle text)
returns text language sql immutable set search_path = public, extensions as $$
  select 'sj-' || left(encode(digest(lower(trim(p_handle)), 'sha256'), 'hex'), 32) || '@sori.local'
$$;

create or replace function sj_register(p_login text, p_password text, p_nick text)
returns void language plpgsql security definer set search_path = public, extensions, auth as $$
declare
  v_login text := lower(trim(coalesce(p_login, '')));
  v_nick  text := trim(coalesce(p_nick, ''));
  v_email text := sj_login_email(v_login);
  v_id    uuid := gen_random_uuid();
begin
  if not sj_valid_id(v_login) then raise exception 'bad_id'; end if;
  if char_length(v_nick) not between 1 and 16 or char_length(coalesce(p_password, '')) < 6 then
    raise exception 'bad_input';
  end if;
  if exists (select 1 from sj_profiles where handle = v_login)
     or exists (select 1 from auth.users where email = v_email) then
    raise exception 'taken';
  end if;
  -- 하루 가입 수 제한(공용 프로젝트 보호)
  if (select count(*) from sj_profiles where created_at > now() - interval '1 day') >= 200 then
    raise exception 'busy';
  end if;

  -- 토큰 계열 컬럼은 반드시 ''. NULL 이면 로그인 시 500 "Database error querying schema".
  insert into auth.users (
    instance_id, id, aud, role, email, encrypted_password,
    email_confirmed_at, created_at, updated_at,
    raw_app_meta_data, raw_user_meta_data,
    confirmation_token, recovery_token, email_change,
    email_change_token_new, email_change_token_current,
    phone_change, phone_change_token, reauthentication_token
  ) values (
    '00000000-0000-0000-0000-000000000000', v_id, 'authenticated', 'authenticated',
    v_email, crypt(p_password, gen_salt('bf')), now(), now(), now(),
    '{"provider":"email","providers":["email"]}'::jsonb, '{"app":"sori-japanese"}'::jsonb,
    '', '', '', '', '', '', '', ''
  );
  insert into auth.identities (id, user_id, provider_id, identity_data, provider, last_sign_in_at, created_at, updated_at)
  values (gen_random_uuid(), v_id, v_id::text,
    jsonb_build_object('sub', v_id::text, 'email', v_email, 'email_verified', true, 'phone_verified', false),
    'email', now(), now(), now());

  insert into sj_profiles (id, handle, nick) values (v_id, v_login, v_nick);
end $$;

revoke all on function sj_register(text, text, text) from public;
grant execute on function sj_register(text, text, text) to anon, authenticated;
