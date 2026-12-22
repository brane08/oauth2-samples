insert into oauth2.users(username, password, email, enabled, last_used)
values ('user1', '{noop}pw', 'user1@domain.com', true, null);
insert into oauth2.users(username, password, email, enabled, last_used)
values ('locked', '{noop}pw', 'locked@domain.com', false, null);
insert into oauth2.authorities(username, authority) values ('user1', 'USER');
insert into oauth2.authorities(username, authority) values ('user1', 'ADMIN');
