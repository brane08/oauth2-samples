-- subset of the sakila/pagila "country" table used by the clients
create table if not exists country
(
    country_id  integer primary key,
    country     varchar(50) not null,
    last_update timestamp   not null default current_timestamp
);
