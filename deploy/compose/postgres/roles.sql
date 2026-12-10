-- The database and its four login roles, which the design requires the deployment to create before the first
-- migration (docs/system/data-model.md, Database access). Test passwords only.
CREATE ROLE chitond_migrate LOGIN PASSWORD 'migrate';
CREATE ROLE chitond_ingress LOGIN PASSWORD 'ingress';
CREATE ROLE chitond_worker  LOGIN PASSWORD 'worker';
CREATE ROLE chitond_web     LOGIN PASSWORD 'web';
CREATE DATABASE chitonscan OWNER chitond_migrate;
