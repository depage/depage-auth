/*
    API Keys Table
    -----------------------------------

    Personal access tokens for programmatic / machine access (e.g. an MCP
    server) — a key authenticates as the user it belongs to, so every
    permission check downstream applies unchanged.

    Only a hash of the key is stored: the secret is high entropy, so it is
    hashed with sha256 (a fast, deterministic hash that allows the unique
    index lookup — unlike passwords, which use bcrypt because they are low
    entropy). The raw key is shown once at creation and never kept.

    `scopes` is a JSON list of scope strings; NULL means the key carries the
    full permissions of its user. v1 issues NULL (full) scopes; the column
    and the checks exist so per-project / read-only keys need no migration
    later.

    @tablename _auth_api_keys
    @connection _auth_user
    @version 1.0.0
*/

CREATE TABLE `_auth_api_keys` (
    `id` int(11) unsigned NOT NULL AUTO_INCREMENT,
    `userId` int(11) unsigned NOT NULL,
    `name` varchar(255) NOT NULL DEFAULT '',
    `keyHash` char(64) NOT NULL,
    `scopes` text NULL,
    `dateCreated` datetime DEFAULT NULL,
    `dateLastUsed` datetime DEFAULT NULL,
    `dateExpires` datetime DEFAULT NULL,
    PRIMARY KEY (`id`),
    UNIQUE KEY `keyHash` (`keyHash`),
    KEY `userId` (`userId`),
    CONSTRAINT `_auth_api_keys_ibfk_1` FOREIGN KEY (`userId`) REFERENCES `_auth_user` (`id`) ON DELETE CASCADE ON UPDATE CASCADE
) ENGINE=InnoDB AUTO_INCREMENT=1 DEFAULT CHARSET=utf8mb4;