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
    encrypted_data bytea not null,
    unique (user_id, path)
);