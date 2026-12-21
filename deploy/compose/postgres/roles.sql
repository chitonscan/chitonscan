-- The database and its four login roles, which the deployment must create before the first migration.
-- Test passwords only.
CREATE ROLE chitond_migrate LOGIN PASSWORD 'migrate';
CREATE ROLE chitond_ingress LOGIN PASSWORD 'ingress';
CREATE ROLE chitond_worker  LOGIN PASSWORD 'worker';
CREATE ROLE chitond_web     LOGIN PASSWORD 'web';
CREATE DATABASE chitonscan OWNER chitond_migrate;
