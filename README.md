# Login Security Component

A lightweight, procedural, and standalone WordPress component for login rate limiting. This module protects your WordPress site from brute-force attacks by tracking failed login attempts from unique IP addresses using the WordPress Transient API.

It is designed to be included directly within a theme and does **not** act as a plugin.

## 🚀 Features

* **Plugin-less Solution:** No need to install a heavy plugin. Just include this component in your theme.
* **IP-Based Blocking:** Tracks login failures by IP address.
* **Transient API:** Uses the fast and efficient built-in WordPress Transient API for temporary data storage.
* **Lightweight:** Minimal code and no administrative interface for maximum performance.
* **Configurable:** Easily set the maximum attempts and lockout duration via constants.

---

## ⚙️ Installation

1.  **Download:**
    Download the `login-security` folder.

2.  **Place Component:**
    Place the entire `hussainas-login-security` folder into your active WordPress theme's directory.
    The final path should look like this:
    `wp-content/themes/your-theme-name/login-security/`

3.  **Include in Theme:**
    Open your active theme's `functions.php` file and add the following line of PHP code, preferably at the top:

    ```php
    // Load the Hussainas Login Security Component
    require_once get_template_directory() . '/login-security/hussainas-login-security.php';
    ```

That's it. The rate limiter is now active.

---

## 🔧 Configuration

You can configure the component's behavior by editing the `define()` constants at the top of the `hussainas-login-security.php` file.

* `HUSSAINAS_LOGIN_MAX_ATTEMPTS`
    * **Description:** The total number of failed attempts allowed before an IP is locked out.
    * **Default:** `5`

* `HUSSAINAS_LOGIN_LOCKOUT_DURATION`
    * **Description:** The duration, in seconds, for which the IP will be blocked.
    * **Default:** `900` (which is 15 minutes)

**Example (Changing lockout to 3 attempts and 30 minutes):**
```php
define( 'HUSSAINAS_LOGIN_MAX_ATTEMPTS', 3 );
define( 'HUSSAINAS_LOGIN_LOCKOUT_DURATION', 30 * 60 );
