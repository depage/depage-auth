<?php

use PHPUnit\Framework\TestCase;

/**
 * Tests for the user class and the session handling of the auth class.
 *
 * PasswordTest covers Password, which is the only part of the package that
 * does not need a database. Everything here needs one and skips itself when
 * none is reachable, so the suite still runs on a machine without mysql.
 *
 * Each test creates its own rows and removes them in tearDown(), so the
 * tests do not depend on each other and leave nothing behind.
 **/
class UserDatabaseTest extends TestCase
{
    protected ?\Depage\Db\Pdo $pdo = null;

    /**
     * ids of the users created by the running test
     *
     * @var array<int>
     **/
    protected array $userIds = [];

    /**
     * session ids created by the running test
     *
     * @var array<string>
     **/
    protected array $sids = [];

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

        foreach ($this->sids as $sid) {
            // Depage\Db\Pdo proxies to PDO, which has no execute() on the
            // connection, so the statement has to be prepared first
            $query = $this->pdo->prepare(
                "DELETE FROM {$this->pdo->prefix}_auth_sessions WHERE sid = :sid"
            );
            $query->execute(['sid' => $sid]);
        }

        foreach ($this->userIds as $id) {
            try {
                $query = $this->pdo->prepare(
                    "DELETE FROM {$this->pdo->prefix}_auth_user WHERE id = :id"
                );
                $query->execute(['id' => $id]);
            } catch (\Throwable $e) {
                // a user that is already gone must not fail the teardown
            }
        }

        $this->sids = [];
        $this->userIds = [];
    }
    // }}}
    // {{{ createUser()
    /**
     * creates a user and registers it for removal
     **/
    protected function createUser(string $name = 'testuser'): \Depage\Auth\User
    {
        $user = new \Depage\Auth\User($this->pdo);

        $user->name = $name . uniqid();
        $user->email = $user->name . '@example.com';
        // Password hashes the password together with the username, so the
        // hash depends on the name assigned above
        $user->setPassword('secret');
        $user->save();

        $this->userIds[] = $user->id;

        return $user;
    }
    // }}}
    // {{{ createSession()
    /**
     * writes a session row for a user and registers it for removal
     **/
    protected function createSession(int $uid, string $sid): string
    {
        $sid = $sid ?? bin2hex(random_bytes(16));

        $query = $this->pdo->prepare(
            "REPLACE INTO {$this->pdo->prefix}_auth_sessions
                (sid, userid, dateLogin, dateLastUpdate)
            VALUES (:sid, :uid, NOW(), NOW())"
        );
        $query->execute(['sid' => $sid, 'uid' => $uid]);

        $this->sids[] = $sid;

        return $sid;
    }
    // }}}

    // {{{ testUpdateSchemaIsIdempotent()
    public function testUpdateSchemaIsIdempotent()
    {
        // updateSchema() runs on every deploy, so running it twice must not
        // fail
        \Depage\Auth\Auth::updateSchema($this->pdo);
        \Depage\Auth\Auth::updateSchema($this->pdo);

        $this->addToAssertionCount(1);
    }
    // }}}
    // {{{ testSaveInsertsAndLoads()
    public function testSaveInsertsAndLoads()
    {
        $user = $this->createUser('saved user');

        $this->assertNotEmpty($user->id);

        $loaded = \Depage\Auth\User::loadById($this->pdo, $user->id);

        $this->assertEquals($user->name, $loaded->name);
        $this->assertEquals($user->email, $loaded->email);
    }
    // }}}
    // {{{ testLoadByUsername()
    public function testLoadByUsername()
    {
        $user = $this->createUser('by name');

        $loaded = \Depage\Auth\User::loadByUsername($this->pdo, $user->name);

        $this->assertEquals($user->id, $loaded->id);
    }
    // }}}
    // {{{ testLoadByUnknownUsernameThrows()
    public function testLoadByUnknownUsernameThrows()
    {
        $this->expectException(\Depage\Auth\Exceptions\User::class);

        \Depage\Auth\User::loadByUsername($this->pdo, 'there is no such user');
    }
    // }}}
    // {{{ testLoadByEmail()
    public function testLoadByEmail()
    {
        $user = $this->createUser('by mail');

        $loaded = \Depage\Auth\User::loadByEmail($this->pdo, $user->email);

        $this->assertEquals($user->id, $loaded->id);
    }
    // }}}
    // {{{ testLoadByFuzzyName()
    public function testLoadByFuzzyName()
    {
        // createUser() appends a uniqid(), so the stored name contains the
        // needle rather than being it. The search is a substring match and
        // the result is sorted by sortname, so other rows can come first;
        // the assertion is that our user is among them.
        $needle = 'fuzzysearch' . uniqid();

        $user = $this->createUser($needle);

        $users = \Depage\Auth\User::loadByFuzzyName($this->pdo, $needle);

        // save() takes the new id from lastInsertId(), which is a string,
        // while a loaded row has an integer, so the ids are compared loosely
        $ids = array_map(fn ($u) => (int) $u->id, $users);

        $this->assertContains((int) $user->id, $ids, 'the user created above is not in the fuzzy search result');
    }
    // }}}
    // {{{ testLoadActiveWithoutSessions()
    public function testLoadActiveWithoutSessions()
    {
        $this->createUser('idle user');

        // a user without a fresh session is not active
        $users = \Depage\Auth\User::loadBy($this->pdo, ['active' => true]);

        foreach ($users as $user) {
            $this->assertNotEquals('idle', substr($user->name, 0, 4));
        }

        $this->addToAssertionCount(1);
    }
    // }}}
    // {{{ testLoadActiveWithSession()
    public function testLoadActiveWithSession()
    {
        $user = $this->createUser('activeuser');

        $this->createSession($user->id, 'activesid' . uniqid());

        $users = \Depage\Auth\User::loadBy($this->pdo, ['active' => true]);

        // see testLoadByFuzzyName: the id from save() is a string
        $ids = array_map(fn ($u) => (int) $u->id, $users);

        $this->assertContains((int) $user->id, $ids, 'a user with a fresh session is not reported as active');
    }
    // }}}
    // {{{ testLoadBySid()
    public function testLoadBySid()
    {
        $user = $this->createUser('session user');

        $sid = $this->createSession($user->id, 'sidsess' . uniqid());

        $loaded = \Depage\Auth\User::loadBySid($this->pdo, $sid);

        $this->assertEquals($user->id, $loaded->id);
    }
    // }}}
    // {{{ testLoadBySidUnknown()
    public function testLoadBySidUnknown()
    {
        $this->assertFalse(\Depage\Auth\User::loadBySid($this->pdo, 'there-is-no-such-session'));
    }
    // }}}
    // {{{ testSetPassword()
    public function testSetPassword()
    {
        $user = $this->createUser('password user');

        $user->setPassword('a new secret');
        $user->save();

        $loaded = \Depage\Auth\User::loadById($this->pdo, $user->id);

        $password = new \Depage\Auth\Password('');

        $this->assertTrue(
            $password->verify($loaded->name, 'a new secret', $loaded->passwordhash),
            'the new password does not verify'
        );
        $this->assertFalse(
            $password->verify($loaded->name, 'secret', $loaded->passwordhash),
            'the old password still verifies'
        );
    }
    // }}}
    // {{{ testLogoutDeletesTheSession()
    public function testLogoutDeletesTheSession()
    {
        $user = $this->createUser('logout user');

        $auth = \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http-cookie');

        $sid = $this->createSession($user->id, 'logoutsid' . uniqid());

        $auth->logout($sid);

        $this->assertFalse(
            \Depage\Auth\User::loadBySid($this->pdo, $sid),
            'the session survived the logout'
        );
    }
    // }}}
    // {{{ testLogoutUnknownSidIsHarmless()
    public function testLogoutUnknownSidIsHarmless()
    {
        $auth = \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http-cookie');

        // logging out a session that is already gone must not raise
        $auth->logout('there-is-no-such-session');

        $this->addToAssertionCount(1);
    }
    // }}}
    // {{{ testGetSessionName()
    public function testGetSessionName()
    {
        // the host is taken from the domain and every character that is not
        // alphanumeric, - or _ is dropped, so the dots of the host go too
        $this->assertEquals(
            'myrealm-examplecom-session',
            \Depage\Auth\Auth::getSessionName('myrealm', 'https://example.com/page')
        );
    }
    // }}}
    // {{{ testGetSessionNameStripsInvalidCharacters()
    public function testGetSessionNameStripsInvalidCharacters()
    {
        // the name ends up in a cookie name, so only -_ and alphanumerics are
        // allowed
        $name = \Depage\Auth\Auth::getSessionName('my realm!', 'https://ex ample.com/');

        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]+session$/', $name);
    }
    // }}}
    // {{{ testFactory()
    public function testFactory()
    {
        // http-digest only builds HttpDigest in compatibility mode, so the
        // plain method falls through to the cookie implementation
        $cases = [
            ['http-cookie', false, \Depage\Auth\Methods\HttpCookie::class],
            ['http_basic', false, \Depage\Auth\Methods\HttpBasic::class],
            ['http-digest', true, \Depage\Auth\Methods\HttpDigest::class],
            ['http-digest', false, \Depage\Auth\Methods\HttpCookie::class],
        ];

        foreach ($cases as [$method, $digestCompat, $expected]) {
            $auth = \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', $method, $digestCompat);

            $this->assertInstanceOf(
                $expected,
                $auth,
                "the method $method with digestCompat=" . var_export($digestCompat, true) . ' built the wrong class'
            );
        }
    }
    // }}}
    // {{{ testFactoryAcceptsUnderscores()
    public function testFactoryAcceptsUnderscores()
    {
        // the method name is normalised, so the config may spell it either
        // way
        $this->assertInstanceOf(
            \Depage\Auth\Methods\HttpBasic::class,
            \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http_basic')
        );

        $this->assertInstanceOf(
            \Depage\Auth\Methods\HttpBasic::class,
            \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http-basic')
        );
    }
    // }}}
    // {{{ testLoggingIsOptional()
    /**
     * Auth must work when Depage\Log\Log is not available.
     *
     * The class is part of the depage-cms bootstrap and not a dependency of
     * this package, so the logger is resolved lazily and a failed lookup must
     * not break authentication.
     **/
    public function testLoggingIsOptional()
    {
        $auth = \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http-cookie');

        $log = (new ReflectionMethod($auth, 'log'))->invoke($auth, 'a message', 'auth');

        // log() returns nothing, so reaching this line is the assertion: the
        // call did not raise even though Depage\Log\Log is not installed
        $this->assertNull($log);
    }
    // }}}
    // {{{ testInjectedLoggerIsUsed()
    public function testInjectedLoggerIsUsed()
    {
        if (!class_exists('\Depage\Auth\Auth')) {
            $this->markTestSkipped('the auth class is not loaded');
        }

        $received = [];

        $fake = new class($received) {
            public function __construct(public array &$sink)
            {
            }

            public function log($arg, $type = 'debug')
            {
                $this->sink[] = $type . ':' . (string) $arg;
            }
        };

        $previous = \Depage\Auth\Auth::$injectedLogger;
        \Depage\Auth\Auth::$injectedLogger = $fake;

        try {
            $auth = \Depage\Auth\Auth::factory($this->pdo, 'realm', 'https://example.com/depage-cms/', 'http-cookie');

            $user = $this->createUser('logged user');

            $sid = $this->createSession($user->id, 'logsess' . uniqid());

            $auth->logout($sid);

            $this->assertNotEmpty($received, 'the injected logger did not receive the logout message');
            $this->assertStringContainsString('auth:', $received[0]);
        } finally {
            \Depage\Auth\Auth::$injectedLogger = $previous;
        }
    }
    // }}}
    // {{{ testSessionsTableHasTheForeign key()
    public function testSessionsTableHasTheForeignKeys()
    {
        // sessions belong to a user and are removed with it
        $query = $this->pdo->prepare(
            "SELECT DISTINCT CONSTRAINT_NAME
            FROM information_schema.KEY_COLUMN_USAGE
            WHERE TABLE_SCHEMA = DATABASE()
                AND TABLE_NAME = :table
                AND REFERENCED_TABLE_NAME IS NOT NULL"
        );
        $query->execute(['table' => $this->pdo->prefix . '_auth_sessions']);

        $constraints = [];

        while ($row = $query->fetchObject()) {
            $constraints[] = $row->CONSTRAINT_NAME;
        }

        $this->assertNotEmpty($constraints, 'the sessions table has no foreign key to the user table');
    }
    // }}}
}

/* vim:set ft=php sw=4 sts=4 fdm=marker et : */