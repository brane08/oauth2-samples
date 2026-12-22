-- password is bcrypt("password"); same hash as schema/seed.sql
insert into oauth2.users(username, password, email, enabled, last_used)
values ('user1', '{bcrypt}$2a$10$/lHY/LC07uI64XMhL8nKDOx2K/MFoc.jQGteeEpZECYvt.VQZNyTC', 'user1@domain.com', true, null);
insert into oauth2.users(username, password, email, enabled, last_used)
values ('disabled', '{bcrypt}$2a$10$/lHY/LC07uI64XMhL8nKDOx2K/MFoc.jQGteeEpZECYvt.VQZNyTC', 'disabled@domain.com', false, null);
insert into oauth2.authorities(username, authority) values ('user1', 'USER');
insert into oauth2.authorities(username, authority) values ('disabled', 'USER');
