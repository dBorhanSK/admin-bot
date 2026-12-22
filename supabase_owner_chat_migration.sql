-- Borhan_SK Group Guard: owner-controlled group/channel registry migration.
-- Run once in Supabase SQL Editor for the standalone Guard project.
-- The service-role key stays on Render only; never put it in GitHub/browser code.

create table if not exists public.guard_chat_registry (
    chat_id bigint primary key,
    title text not null default '',
    chat_type text not null default 'unknown',
    status text not null default 'active',
    is_allowed boolean not null default false,
    updated_at timestamptz not null default now()
);

create index if not exists guard_chat_registry_status_updated_idx
    on public.guard_chat_registry (status, updated_at desc);
create index if not exists guard_chat_registry_allowed_idx
    on public.guard_chat_registry (is_allowed);

create table if not exists public.guard_bot_settings (
    setting_key text primary key,
    setting_value jsonb not null default '{}'::jsonb,
    updated_at timestamptz not null default now()
);

insert into public.guard_bot_settings (setting_key, setting_value)
values ('auto_leave_unapproved_chats', '{"enabled": false}'::jsonb)
on conflict (setting_key) do nothing;

-- Keep these tables server-side only. The bot accesses them through the
-- Supabase service-role key stored as a Render environment variable.
alter table public.guard_chat_registry enable row level security;
alter table public.guard_bot_settings enable row level security;
grant all on table public.guard_chat_registry to service_role;
grant all on table public.guard_bot_settings to service_role;
