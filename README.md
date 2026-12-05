# depage-auth

**Users, sessions and the three http authentication methods.**

depage-auth keeps its users in a database table and authenticates a request
against it. It ships three methods — a session cookie, http basic and http
digest — and the application picks one with the factory.

## Features

- **Three methods.** `HttpCookie` for a normal login form, `HttpBasic` and
  `HttpDigest` for a protected directory. `Auth::factory()` returns the one you
  ask for.
- **Users are entities.** `User` extends [depage/entity](https://github.com/depage/depage-entity),
  so its fields are declared once and it knows how to save itself.
- **Passwords hashed with `password_hash()`.** The realm takes part in the
  hash, so a leaked table of one application says nothing about another.
- **`needsRehash()`** tells you whether a stored hash still uses the current
  algorithm, so a login can upgrade it silently.
- **Sessions in the database.** The session id is stored next to the user, so a
  session can be revoked and a user can be logged out everywhere.
- **Lookup by username, by email, by id, by sid, by confirm id, by reset id.**
  Everything a login, a confirmation mail or a password reset needs.
- **Caching.** `CachedUser` reads a user once and keeps it, so a page that
  needs the current user ten times does not query ten times.
- **Logging is optional.** The package logs through
  [depage/log](https://github.com/depage/depage-log) when it is installed and
  stays silent when it is not.

## Requirements

- **PHP >= 8.3** with the `mbstring` extension
- [depage/db](https://github.com/depage/depage-db),
  [depage/entity](https://github.com/depage/depage-entity),
  [depage/http](https://github.com/depage/depage-http) and
  [depage/session](https://github.com/depage/depage-session)

## Installation

```sh
composer require depage/auth
```

## Usage

Pick a method and enforce it:

```php
use Depage\Auth\Auth;
use Depage\Auth\User;

$auth = Auth::factory($pdo, 'my realm', 'https://example.com/', 'http-cookie');

if (!$auth->enforce()) {
    // the visitor is not logged in
    header('Location: /login');
    exit;
}

// the authenticated session
echo $auth->sid;
echo $auth->uid;

// and the user behind it
$user = User::loadBySid($pdo, $auth->sid);
```

The methods are `http-cookie`, `http-basic` and `http-digest`; an underscore is
read as a dash, so `http_basic` works too. `http-digest` needs
`$digestCompat` to be true, because the digest needs the plain password:

```php
$auth = Auth::factory($pdo, 'my realm', 'https://example.com/', 'http-digest', true);
```

Users:

```php
use Depage\Auth\User;

// look a user up
$user = User::loadByUsername($pdo, 'frank');
$user = User::loadByEmail($pdo, 'frank@example.com');
$user = User::loadById($pdo, 42);
$user = User::loadByConfirmId($pdo, $confirmId);
$user = User::loadByResetPasswordId($pdo, $resetId);

// or search by name
$users = User::loadByFuzzyName($pdo, 'fran');

// a new user
$user = new User($pdo);
$user->username = 'frank';
$user->email = 'frank@example.com';
$user->save();
```

Change a password:

```php
$user->setPassword('new password');
```

`setPassword()` hashes with `password_hash()`. `Password` does the hashing, and
`needsRehash()` tells you whether a stored hash still uses the current
algorithm:

```php
use Depage\Auth\Password;

$password = new Password('my realm');

if ($password->needsRehash($storedHash)) {
    // rehash on the next successful login
}
```

Log out:

```php
$auth->logout();          // the current session
$auth->logout($sid);      // one specific session
```

The tables are created by `Auth::updateSchema()`:

```php
Auth::updateSchema($pdo);
```

## Development

```sh
make test       # run the PHPUnit test suite (needs a MySQL/MariaDB server)
make cs         # check the code style
make compat     # check the PHP version compatibility
make doc        # generate the API documentation
```

## License (dual)

- GPL-2.0: <https://www.gnu.org/licenses/gpl-2.0.html>
- MIT: <https://opensource.org/licenses/MIT>