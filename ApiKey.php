<?php
/**
 * @file    ApiKey.php
 *
 * Personal access tokens for programmatic / machine access — an MCP
 * server, a script, an integration. A key authenticates as the user it
 * belongs to, so every permission check downstream (project rights, the
 * cms user levels) applies unchanged; the key is only another way to
 * establish the user, parallel to the session cookie.
 *
 * Security model: the secret is high entropy (256 random bits), so it is
 * hashed with sha256 — a fast, deterministic hash that allows the lookup
 * through the unique index on keyHash. This is the opposite of passwords,
 * which are low entropy and use bcrypt (Password) with a per-user verify.
 * The raw key is returned once by create() and never stored; only the
 * hash is kept, so a leaked database does not leak usable keys.
 *
 * copyright (c) 2026 Frank Hellenkamp [jonas@depage.net]
 *
 * @author    Frank Hellenkamp [jonas@depage.net]
 */

namespace Depage\Auth;

class ApiKey
{
    // {{{ variables
    /**
     * @brief prefix
     *
     * the prefix of a generated secret — it identifies the key at a
     * glance (secret scanning, the user recognising their own token)
     **/
    const PREFIX = "dpg_";

    /**
     * @brief secretBytes
     *
     * the random bytes behind a generated secret — 32 bytes are 256 bits
     * of entropy, rendered as 64 hex characters
     **/
    const SECRET_BYTES = 32;

    /**
     * @brief pdo
     **/
    protected $pdo = null;

    /**
     * @brief keyHash
     *
     * the sha256 hash of the secret — kept for the lookup, never
     * serialized
     **/
    protected $keyHash = "";

    /**
     * @brief plaintextKey
     *
     * the raw secret — set by create() only, the one time it is available;
     * never loaded from the database, never serialized
     **/
    public $plaintextKey = null;

    /**
     * @brief id
     **/
    public $id = null;

    /**
     * @brief userId
     *
     * the user the key authenticates as
     **/
    public $userId = null;

    /**
     * @brief name
     *
     * the label the user gives the key ("my laptop", "CI")
     **/
    public $name = "";

    /**
     * @brief scopes
     *
     * the raw JSON scope list, or null for the full permissions of the
     * user — see getScopes()
     **/
    public $scopes = null;

    /**
     * @brief dateCreated
     **/
    public $dateCreated = null;

    /**
     * @brief dateLastUsed
     **/
    public $dateLastUsed = null;

    /**
     * @brief dateExpires
     *
     * null when the key does not expire
     **/
    public $dateExpires = null;
    // }}}

    // {{{ constructor
    /**
     * @param \Depage\Db\Pdo $pdo
     **/
    public function __construct($pdo)
    {
        $this->pdo = $pdo;
    }
    // }}}

    // {{{ create()
    /**
     * creates a key for a user and returns it with the raw secret
     *
     * The secret is generated here, hashed for storage and returned once
     * as plaintextKey — it is not recoverable afterwards, only the hash
     * is kept. The caller has to show it to the user before discarding
     * it.
     *
     * @param \Depage\Db\Pdo $pdo
     * @param \Depage\Auth\User|int $user the key authenticates as, or the user id
     * @param string $name the label the user gives the key
     * @param array|null $scopes the scope list, null for the full permissions
     * @param string|null $expires expiry as "Y-m-d H:i:s", null to not expire
     * @return \Depage\Auth\ApiKey the key, with plaintextKey set
     **/
    public static function create($pdo, $user, $name = "", $scopes = null, $expires = null)
    {
        $secret = self::generateSecret();

        $userId = is_object($user) ? $user->id : (int) $user;

        $query = $pdo->prepare(
            "INSERT INTO {$pdo->prefix}_auth_api_keys
                (userId, name, keyHash, scopes, dateCreated, dateExpires)
            VALUES (:userId, :name, :keyHash, :scopes, NOW(), :dateExpires)"
        );

        $query->execute([
            "userId" => $userId,
            "name" => $name,
            "keyHash" => self::hash($secret),
            "scopes" => self::encodeScopes($scopes),
            "dateExpires" => $expires,
        ]);

        $key = new self($pdo);
        $key->id = (int) $pdo->lastInsertId();
        $key->userId = $userId;
        $key->name = $name;
        $key->scopes = self::encodeScopes($scopes);
        $key->dateCreated = date("Y-m-d H:i:s");
        $key->dateExpires = $expires;
        $key->plaintextKey = $secret;

        return $key;
    }
    // }}}

    // {{{ loadBySecret()
    /**
     * loads a key from the raw secret, fail-closed
     *
     * Returns null when no key matches the secret or when it has expired —
     * the expiry is checked here so a caller cannot accidentally use an
     * expired key.
     *
     * @param \Depage\Db\Pdo $pdo
     * @param string $secret the raw key
     * @return \Depage\Auth\ApiKey|null
     **/
    public static function loadBySecret($pdo, $secret)
    {
        if (empty($secret)) {
            return null;
        }

        $row = self::fetchRow(
            $pdo,
            "SELECT * FROM {$pdo->prefix}_auth_api_keys WHERE keyHash = :hash",
            ["hash" => self::hash($secret)]
        );

        if ($row === null) {
            return null;
        }

        $key = self::fromRow($pdo, $row);

        if ($key->isExpired()) {
            return null;
        }

        return $key;
    }
    // }}}

    // {{{ resolveUser()
    /**
     * resolves the raw secret to the user it authenticates as
     *
     * The entry point for an api-key authenticated request: null when the
     * secret is unknown or expired, when the user is gone, or when the
     * user is disabled; the key's last-used marker is updated on success.
     * The returned user carries the permissions every downstream check
     * applies — the key adds no permission of its own.
     *
     * @param \Depage\Db\Pdo $pdo
     * @param string $secret the raw key
     * @return \Depage\Auth\User|null
     **/
    public static function resolveUser($pdo, $secret)
    {
        $key = self::loadBySecret($pdo, $secret);

        if ($key === null) {
            return null;
        }

        try {
            $user = User::loadById($pdo, $key->userId);
        } catch (Exceptions\User $e) {
            // the user the key belonged to is gone
            return null;
        }

        if ($user->disabled) {
            return null;
        }

        $key->touch();

        return $user;
    }
    // }}}

    // {{{ loadByUser()
    /**
     * the keys of a user, oldest first
     *
     * @param \Depage\Db\Pdo $pdo
     * @param int $userId
     * @return array<\Depage\Auth\ApiKey>
     **/
    public static function loadByUser($pdo, $userId)
    {
        $rows = self::fetchAll(
            $pdo,
            "SELECT * FROM {$pdo->prefix}_auth_api_keys WHERE userId = :userId ORDER BY dateCreated, id",
            ["userId" => (int) $userId]
        );

        $keys = [];

        foreach ($rows as $row) {
            $keys[] = self::fromRow($pdo, $row);
        }

        return $keys;
    }
    // }}}

    // {{{ loadById()
    /**
     * loads a key by its id
     *
     * @param \Depage\Db\Pdo $pdo
     * @param int $id
     * @return \Depage\Auth\ApiKey|null
     **/
    public static function loadById($pdo, $id)
    {
        $row = self::fetchRow(
            $pdo,
            "SELECT * FROM {$pdo->prefix}_auth_api_keys WHERE id = :id",
            ["id" => (int) $id]
        );

        return $row === null ? null : self::fromRow($pdo, $row);
    }
    // }}}

    // {{{ touch()
    /**
     * records that the key was just used
     *
     * @return void
     **/
    public function touch()
    {
        $query = $this->pdo->prepare(
            "UPDATE {$this->pdo->prefix}_auth_api_keys SET dateLastUsed = NOW() WHERE id = :id"
        );

        $query->execute(["id" => $this->id]);

        $this->dateLastUsed = date("Y-m-d H:i:s");
    }
    // }}}

    // {{{ delete()
    /**
     * revokes the key — it stops working immediately
     *
     * @return void
     **/
    public function delete()
    {
        $query = $this->pdo->prepare(
            "DELETE FROM {$this->pdo->prefix}_auth_api_keys WHERE id = :id"
        );

        $query->execute(["id" => $this->id]);
    }
    // }}}

    // {{{ isExpired()
    /**
     * whether the key has passed its expiry — null never expires
     *
     * @return bool
     **/
    public function isExpired()
    {
        if (empty($this->dateExpires)) {
            return false;
        }

        return strtotime($this->dateExpires) < time();
    }
    // }}}

    // {{{ getScopes()
    /**
     * the scope list, or null for the full permissions of the user
     *
     * @return array|null
     **/
    public function getScopes()
    {
        if ($this->scopes === null || $this->scopes === "") {
            return null;
        }

        $decoded = json_decode($this->scopes, true);

        return is_array($decoded) ? $decoded : null;
    }
    // }}}

    // {{{ hasScope()
    /**
     * whether the key carries a scope
     *
     * A key without scopes (null) carries the full permissions of its
     * user; a "*" in the list is the same. v1 issues null scopes — the
     * check is here so scoped keys need no change when they arrive.
     *
     * @param string $scope
     * @return bool
     **/
    public function hasScope($scope)
    {
        $scopes = $this->getScopes();

        if ($scopes === null || in_array("*", $scopes, true)) {
            return true;
        }

        return in_array($scope, $scopes, true);
    }
    // }}}

    // {{{ jsonSerialize()
    /**
     * the key as it is handed to an interface or an api
     *
     * Never carries the hash or the secret — only the metadata.
     *
     * @return array
     **/
    public function jsonSerialize(): array
    {
        return [
            "id" => $this->id,
            "userId" => $this->userId,
            "name" => $this->name,
            "scopes" => $this->getScopes(),
            "dateCreated" => $this->dateCreated,
            "dateLastUsed" => $this->dateLastUsed,
            "dateExpires" => $this->dateExpires,
        ];
    }
    // }}}

    // {{{ generateSecret()
    /**
     * a new high-entropy secret
     *
     * @return string
     **/
    protected static function generateSecret()
    {
        return self::PREFIX . bin2hex(random_bytes(self::SECRET_BYTES));
    }
    // }}}

    // {{{ hash()
    /**
     * the stored form of a secret
     *
     * sha256 — deterministic, so the unique index on keyHash finds the key;
     * safe because the secret itself is 256 bits of randomness.
     *
     * @param string $secret
     * @return string
     **/
    protected static function hash($secret)
    {
        return hash("sha256", $secret);
    }
    // }}}

    // {{{ encodeScopes()
    /**
     * the stored form of a scope list — null stays null (full permissions)
     *
     * @param array|null $scopes
     * @return string|null
     **/
    protected static function encodeScopes($scopes)
    {
        if ($scopes === null) {
            return null;
        }

        return json_encode(array_values((array) $scopes));
    }
    // }}}

    // {{{ fromRow()
    /**
     * builds a key from a database row
     *
     * @param \Depage\Db\Pdo $pdo
     * @param array $row
     * @return \Depage\Auth\ApiKey
     **/
    protected static function fromRow($pdo, $row)
    {
        $key = new self($pdo);

        $key->id = (int) $row["id"];
        $key->userId = (int) $row["userId"];
        $key->name = $row["name"];
        $key->keyHash = $row["keyHash"];
        $key->scopes = $row["scopes"];
        $key->dateCreated = $row["dateCreated"];
        $key->dateLastUsed = $row["dateLastUsed"];
        $key->dateExpires = $row["dateExpires"];

        return $key;
    }
    // }}}

    // {{{ fetchRow()
    /**
     * a single row or null
     *
     * @param \Depage\Db\Pdo $pdo
     * @param string $sql
     * @param array $params
     * @return array|null
     **/
    protected static function fetchRow($pdo, $sql, $params)
    {
        $query = $pdo->prepare($sql);
        $query->execute($params);
        $query->setFetchMode(\PDO::FETCH_ASSOC);

        $row = $query->fetch();

        return $row === false ? null : $row;
    }
    // }}}

    // {{{ fetchAll()
    /**
     * all matching rows
     *
     * @param \Depage\Db\Pdo $pdo
     * @param string $sql
     * @param array $params
     * @return array
     **/
    protected static function fetchAll($pdo, $sql, $params)
    {
        $query = $pdo->prepare($sql);
        $query->execute($params);
        $query->setFetchMode(\PDO::FETCH_ASSOC);

        return $query->fetchAll();
    }
    // }}}
}

/* vim:set ft=php sw=4 sts=4 fdm=marker et : */