<?php

use PHPUnit\Framework\TestCase;

/**
 * Tests for the API key class.
 *
 * API keys are personal access tokens for machine access: a key
 * authenticates as its user, so the resolution is the security-critical
 * part — an unknown, expired or orphaned secret must never resolve, and
 * the raw secret must never be stored or leaked.
 *
 * Needs a database and skips itself when none is reachable, like
 * UserDatabaseTest. The keys cascade-delete with their user (the foreign
 * key), so tearDown only removes the users.
 **/
class ApiKeyDatabaseTest extends TestCase
{
    protected ?\Depage\Db\Pdo $pdo = null;

    /**
     * ids of the users created by the running test
     *
     * @var array<int>
     **/
    protected array $userIds = [];

    // {{{ setUp()
    protected function setUp(): void
    {
        $this->pdo = depage_test_pdo('auth_test_');

        if ($this->pdo === null) {
            depage_test_require_database();
            $this->markTestSkipped('no test database available');
        }

        \Depage\Auth\Auth::updateSchema($this->pdo);
    }
    // }}}

    // {{{ tearDown()
    protected function tearDown(): void
    {
        if ($this->pdo === null) {
            return;
        }

        foreach ($this->userIds as $id) {
            try {
                // the keys of the user cascade-delete with it
                $query = $this->pdo->prepare(
                    "DELETE FROM {$this->pdo->prefix}_auth_user WHERE id = :id"
                );
                $query->execute(['id' => $id]);
            } catch (\Throwable $e) {
                // a user that is already gone must not fail the teardown
            }
        }

        $this->userIds = [];
    }
    // }}}

    // {{{ createUser()
    /**
     * creates a user and registers it for removal
     **/
    protected function createUser(string $name = 'apikeyuser'): \Depage\Auth\User
    {
        $user = new \Depage\Auth\User($this->pdo);

        $user->name = $name . uniqid();
        $user->email = $user->name . '@example.com';
        $user->setPassword('secret');
        $user->save();

        $this->userIds[] = $user->id;

        return $user;
    }
    // }}}

    // {{{ row()
    /**
     * the stored row of a key
     **/
    protected function row(int $id): array
    {
        $query = $this->pdo->prepare(
            "SELECT * FROM {$this->pdo->prefix}_auth_api_keys WHERE id = :id"
        );
        $query->execute(['id' => $id]);
        $query->setFetchMode(\PDO::FETCH_ASSOC);

        return $query->fetch();
    }
    // }}}

    // {{{ testCreateStoresAHashAndNotTheSecret()
    public function testCreateStoresAHashAndNotTheSecret()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');

        // the secret is handed out once, with the identifying prefix
        $this->assertNotEmpty($key->plaintextKey);
        $this->assertStringStartsWith('dpg_', $key->plaintextKey);

        // the database carries the sha256 hash, never the secret
        $row = $this->row($key->id);
        $this->assertSame(hash('sha256', $key->plaintextKey), $row['keyHash']);
        $this->assertStringNotContainsString($key->plaintextKey, $row['keyHash']);

        // and the serialized form leaks neither
        $serialized = json_encode($key->jsonSerialize());
        $this->assertStringNotContainsString($key->plaintextKey, $serialized);
        $this->assertStringNotContainsString($row['keyHash'], $serialized);
    }
    // }}}

    // {{{ testSecretsAreUnique()
    public function testSecretsAreUnique()
    {
        $user = $this->createUser();

        $a = \Depage\Auth\ApiKey::create($this->pdo, $user, 'a');
        $b = \Depage\Auth\ApiKey::create($this->pdo, $user, 'b');

        $this->assertNotSame($a->plaintextKey, $b->plaintextKey);
    }
    // }}}

    // {{{ testResolveUser()
    public function testResolveUser()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');

        $resolved = \Depage\Auth\ApiKey::resolveUser($this->pdo, $key->plaintextKey);

        $this->assertNotNull($resolved);
        // a freshly saved user carries lastInsertId() (a string), a loaded
        // one the native column type — compare the values, not the types
        $this->assertSame((int) $user->id, (int) $resolved->id);
    }
    // }}}

    // {{{ testLoadBySecretRoundTrips()
    public function testLoadBySecretRoundTrips()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');

        $loaded = \Depage\Auth\ApiKey::loadBySecret($this->pdo, $key->plaintextKey);

        $this->assertNotNull($loaded);
        $this->assertSame((int) $key->id, (int) $loaded->id);
        $this->assertSame((int) $user->id, (int) $loaded->userId);
        $this->assertSame('laptop', $loaded->name);
        // a key loaded from the database never carries the secret
        $this->assertNull($loaded->plaintextKey);
    }
    // }}}

    // {{{ testUnknownSecretDoesNotResolve()
    public function testUnknownSecretDoesNotResolve()
    {
        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, 'dpg_doesnotexist'));
        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, ''));
        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, null));
        $this->assertNull(\Depage\Auth\ApiKey::loadBySecret($this->pdo, 'dpg_doesnotexist'));
    }
    // }}}

    // {{{ testExpiredKeyDoesNotResolve()
    public function testExpiredKeyDoesNotResolve()
    {
        $user = $this->createUser();

        $key = \Depage\Auth\ApiKey::create(
            $this->pdo,
            $user,
            'expired',
            null,
            date('Y-m-d H:i:s', time() - 3600)
        );

        $this->assertTrue($key->isExpired());
        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, $key->plaintextKey));

        // a key that has not expired yet resolves
        $valid = \Depage\Auth\ApiKey::create(
            $this->pdo,
            $user,
            'valid',
            null,
            date('Y-m-d H:i:s', time() + 3600)
        );

        $this->assertFalse($valid->isExpired());
        $this->assertNotNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, $valid->plaintextKey));

        // and a key without an expiry never does
        $forever = \Depage\Auth\ApiKey::create($this->pdo, $user, 'forever');
        $this->assertFalse($forever->isExpired());
    }
    // }}}

    // {{{ testKeyOfDeletedUserDoesNotResolve()
    public function testKeyOfDeletedUserDoesNotResolve()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');
        $secret = $key->plaintextKey;

        // the user goes away — the key cascades with it and the secret is
        // dead either way
        $query = $this->pdo->prepare(
            "DELETE FROM {$this->pdo->prefix}_auth_user WHERE id = :id"
        );
        $query->execute(['id' => $user->id]);

        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, $secret));
    }
    // }}}

    // {{{ testDeleteRevokesTheKey()
    public function testDeleteRevokesTheKey()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');
        $secret = $key->plaintextKey;
        $id = $key->id;

        $key->delete();

        $this->assertNull(\Depage\Auth\ApiKey::resolveUser($this->pdo, $secret));
        $this->assertNull(\Depage\Auth\ApiKey::loadById($this->pdo, $id));
    }
    // }}}

    // {{{ testLoadByUser()
    public function testLoadByUser()
    {
        $user = $this->createUser();
        $other = $this->createUser();

        \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');
        \Depage\Auth\ApiKey::create($this->pdo, $user, 'ci');
        \Depage\Auth\ApiKey::create($this->pdo, $other, 'theirs');

        $keys = \Depage\Auth\ApiKey::loadByUser($this->pdo, $user->id);

        $this->assertCount(2, $keys);
        $this->assertSame(['laptop', 'ci'], array_column($keys, 'name'));

        // the other user's keys are not mixed in
        $this->assertCount(1, \Depage\Auth\ApiKey::loadByUser($this->pdo, $other->id));
    }
    // }}}

    // {{{ testScopes()
    public function testScopes()
    {
        $user = $this->createUser();

        // a scoped key carries its list and nothing else
        $scoped = \Depage\Auth\ApiKey::create(
            $this->pdo,
            $user,
            'scoped',
            ['project:foo', 'project:bar']
        );

        $this->assertSame(['project:foo', 'project:bar'], $scoped->getScopes());
        $this->assertTrue($scoped->hasScope('project:foo'));
        $this->assertFalse($scoped->hasScope('project:baz'));

        // a key without scopes carries the full permissions of its user
        $full = \Depage\Auth\ApiKey::create($this->pdo, $user, 'full');

        $this->assertNull($full->getScopes());
        $this->assertTrue($full->hasScope('anything'));
    }
    // }}}

    // {{{ testResolveTouchesLastUsed()
    public function testResolveTouchesLastUsed()
    {
        $user = $this->createUser();
        $key = \Depage\Auth\ApiKey::create($this->pdo, $user, 'laptop');

        $this->assertNull($key->dateLastUsed);

        \Depage\Auth\ApiKey::resolveUser($this->pdo, $key->plaintextKey);

        $reloaded = \Depage\Auth\ApiKey::loadById($this->pdo, $key->id);
        $this->assertNotNull($reloaded->dateLastUsed);
    }
    // }}}
}

/* vim:set ft=php sw=4 sts=4 fdm=marker et : */