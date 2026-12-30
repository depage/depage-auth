<?php

use PHPUnit\Framework\TestCase;

/**
 * the cookie method exposes its properties as public API and the cms
 * changes them after the factory — the session lifetime and the
 * samesite attribute (see Depage\Cms\Ui\Base). php re-emits the
 * session cookie on session_start(), also when it resumes an existing
 * session, with the parameters from session_set_cookie_params() — so
 * the params have to reflect the current properties on every request,
 * not only the ones the constructor saw.
 *
 * these tests pin that: the constructor applies the params, and the
 * properties that change after the factory take effect when they are
 * applied again — in startSession(), the per request resume path.
 **/
class HttpCookieTest extends TestCase
{
    // {{{ variables
    /**
     * @brief the session name to restore in tearDown
     * @var string
     **/
    protected $savedSessionName = "";
    // }}}

    // {{{ setUp
    protected function setUp(): void
    {
        // every test starts without a session — session_abort() ends
        // the session of the previous test
        if (session_status() === \PHP_SESSION_ACTIVE) {
            session_abort();
        }

        $_SESSION = [];
        $this->savedSessionName = session_name();

        // the secure flag follows the request — the cli has none
        unset($_SERVER["HTTPS"], $_SERVER["HTTP_X_FORWARDED_PROTO"]);
    }
    // }}}
    // {{{ tearDown
    protected function tearDown(): void
    {
        if (session_status() === \PHP_SESSION_ACTIVE) {
            session_abort();
        }

        $_SESSION = [];
        session_name($this->savedSessionName);
    }
    // }}}
    // {{{ testConstructorAppliesTheCookieParams
    public function testConstructorAppliesTheCookieParams()
    {
        new HttpCookieTestStub(null, "depage::cms", "http://base.test/depage-cms/");

        $params = session_get_cookie_params();

        // the defaults of the properties — the constructor bakes them
        // into the module params
        $this->assertSame(86400, $params["lifetime"]);
        $this->assertSame("/depage-cms/", $params["path"]);
        $this->assertSame(".base.test", $params["domain"]);
        $this->assertFalse($params["secure"]);
        $this->assertTrue($params["httponly"]);
        $this->assertSame("None", $params["samesite"]);
    }
    // }}}
    // {{{ testPropertyChangesAfterTheFactoryTakeEffectWhenAppliedAgain
    public function testPropertyChangesAfterTheFactoryTakeEffectWhenAppliedAgain()
    {
        $cookie = new HttpCookieTestStub(null, "depage::cms", "http://base.test/depage-cms/");

        // the way the cms configures it after the factory
        $cookie->sessionLifetime = 7 * 24 * 60 * 60;
        $cookie->cookieSameSite = "Lax";

        // the regression: the module params still hold the values the
        // constructor saw — without re-applying, every request would
        // reset the cookie to None and 1 day
        $params = session_get_cookie_params();
        $this->assertSame("None", $params["samesite"]);
        $this->assertSame(86400, $params["lifetime"]);

        $cookie->callApplyCookieParams();

        $params = session_get_cookie_params();
        $this->assertSame("Lax", $params["samesite"]);
        $this->assertSame(604800, $params["lifetime"]);
        // the domain keeps its shape — the dotted host
        $this->assertSame(".base.test", $params["domain"]);
    }
    // }}}
    // {{{ testStartSessionAppliesTheCurrentParams
    public function testStartSessionAppliesTheCurrentParams()
    {
        $cookie = new HttpCookieTestStub(null, "depage::cms", "http://base.test/depage-cms/");

        $cookie->sessionLifetime = 7 * 24 * 60 * 60;
        $cookie->cookieSameSite = "Lax";

        // a valid sid — the resume path must not hit the database
        $cookie->valid = true;
        $cookie->sid = "abcdef0123456789abcdef0123456789";

        $sid = $cookie->callStartSession();

        $this->assertSame("abcdef0123456789abcdef0123456789", $sid);

        // the resumed session does not have to keep the given id — php
        // regenerates it under some session settings (strict mode
        // rejects ids without stored data) — what matters here is that
        // the session started and that the cookie params were
        // re-applied before it
        $this->assertSame(\PHP_SESSION_ACTIVE, session_status());

        // session_start() re-emits the cookie with the module params —
        // they must be the current ones, so the resumed session does
        // not reset the cookie to the constructor's values
        $params = session_get_cookie_params();
        $this->assertSame("Lax", $params["samesite"]);
        $this->assertSame(604800, $params["lifetime"]);
    }
    // }}}
    // {{{ testStartSessionWithIncludeSubdomainsDoesNotDoubleTheDomain
    public function testStartSessionWithIncludeSubdomainsDoesNotDoubleTheDomain()
    {
        $cookie = new HttpCookieTestStub(null, "depage::cms", "http://base.test/depage-cms/");

        // startSession() adds the leading dot itself for
        // includeSubdomains — the params application must not add a
        // second one
        $cookie->includeSubdomains = true;
        $cookie->valid = true;
        $cookie->sid = "abcdef0123456789abcdef0123456789";

        $cookie->callStartSession();

        $params = session_get_cookie_params();
        $this->assertSame(".base.test", $params["domain"]);
    }
    // }}}
}

/**
 * the cookie under test — the params application and the session
 * start are protected, the test calls them
 */
class HttpCookieTestStub extends \Depage\Auth\Methods\HttpCookie
{
    public function callApplyCookieParams()
    {
        $this->applyCookieParams();
    }

    public function callStartSession()
    {
        return $this->startSession();
    }
}