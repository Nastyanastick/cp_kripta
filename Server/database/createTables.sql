drop table if exists file_chunks;
drop table if exists files;
drop table if exists users;

create table users (
    user_id integer generated always as identity primary key,
    login varchar not null unique,
    password_hash bytea not null,
    salt bytea not null,
    token_hash bytea unique,
    token_expires_at timestamptz
);

create table files (
    file_id integer generated always as identity primary key,
    user_id integer not null references users(user_id),
    name varchar not null,
    path text not null,
    size bigint not null check (size >= 0),
    algorithm varchar not null,
    word_size integer,
    rounds integer,
    cipher_mode varchar not null,
    padding_mode varchar not null,
    iv bytea not null,
    upload_completed boolean not null default false,
    unique (user_id, path)
);

create table file_chunks (
    file_id integer not null references files(file_id) on delete cascade,
    chunk_offset bigint not null check (chunk_offset >= 0),
    encrypted_data bytea not null,
    primary key (file_id, chunk_offset)
);