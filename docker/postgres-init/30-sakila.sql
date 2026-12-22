-- Runs after 10-create.sql / 20-seed.sql (mounted from ../schema).
-- sso-client1 and sso-client3 read the sakila/pagila "country" table from their own database.
create database sakila;
\connect sakila
create table if not exists country
(
    country_id  integer primary key,
    country     varchar(50) not null,
    last_update timestamp   not null default current_timestamp
);

insert into country(country_id, country, last_update) values
(1, 'Afghanistan', timestamp '2006-02-15 09:44:00'),
(2, 'Algeria', timestamp '2006-02-15 09:44:00'),
(3, 'American Samoa', timestamp '2006-02-15 09:44:00'),
(4, 'Angola', timestamp '2006-02-15 09:44:00'),
(5, 'Anguilla', timestamp '2006-02-15 09:44:00'),
(6, 'Argentina', timestamp '2006-02-15 09:44:00'),
(7, 'Armenia', timestamp '2006-02-15 09:44:00'),
(8, 'Australia', timestamp '2006-02-15 09:44:00'),
(9, 'Austria', timestamp '2006-02-15 09:44:00'),
(10, 'Azerbaijan', timestamp '2006-02-15 09:44:00'),
(11, 'Bahrain', timestamp '2006-02-15 09:44:00'),
(12, 'Bangladesh', timestamp '2006-02-15 09:44:00'),
(13, 'Belarus', timestamp '2006-02-15 09:44:00'),
(14, 'Bolivia', timestamp '2006-02-15 09:44:00'),
(15, 'Brazil', timestamp '2006-02-15 09:44:00'),
(16, 'Brunei', timestamp '2006-02-15 09:44:00'),
(17, 'Bulgaria', timestamp '2006-02-15 09:44:00'),
(18, 'Cambodia', timestamp '2006-02-15 09:44:00'),
(19, 'Cameroon', timestamp '2006-02-15 09:44:00'),
(20, 'Canada', timestamp '2006-02-15 09:44:00'),
(21, 'Chad', timestamp '2006-02-15 09:44:00'),
(22, 'Chile', timestamp '2006-02-15 09:44:00');
