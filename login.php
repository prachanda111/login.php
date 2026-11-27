<?php
// login.php - log in. Checks the CAPTCHA, then the username and the hashed password.
session_start();
include "db.php";

if (isset($_SESSION["user_id"])) {                 // already logged in
    header("Location: 5cs045-task1-2582013.php");
    exit;
}
if (empty($_SESSION["csrf_token"])) {
    $_SESSION["csrf_token"] = bin2hex(random_bytes(32));
}

$error    = "";
$username = "";
$justRegistered = isset($_GET["registered"]);

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    if (!hash_equals($_SESSION["csrf_token"], $_POST["csrf_token"] ?? "")) {
        die("Invalid form submission.");
    }

    // INPUT FILTERING
    $username = trim($_POST["username"] ?? "");
    $password = $_POST["password"] ?? "";
    $typed    = strtoupper(trim($_POST["captcha"] ?? ""));

    // CAPTCHA: compare with the code captcha.php saved, then throw it away (one use only)
    $expected = $_SESSION["captcha"] ?? "";
    unset($_SESSION["captcha"]);

    if ($expected === "" || !hash_equals($expected, $typed)) {
        $error = "The CAPTCHA code was wrong. Please try again.";
    } elseif (!preg_match("/^[A-Za-z0-9_]{3,30}$/", $username) || $password === "") {
        $error = "Invalid username or password.";
    } else {
        $stmt = $mysqli->prepare("SELECT user_id, password_hash FROM users WHERE username = ?");
        $stmt->bind_param("s", $username);
        $stmt->execute();
        $stmt->bind_result($userId, $hash);
        $found = $stmt->fetch();
        $stmt->close();

        // password_verify() checks the typed password against the stored hash
        if ($found && password_verify($password, $hash)) {
            session_regenerate_id(true);           // new session id stops "session fixation" attacks
            $_SESSION["user_id"]  = $userId;
            $_SESSION["username"] = $username;
            header("Location: 5cs045-task1-2582013.php");
            exit;
        }
        // Same message whether the username or the password was wrong, so attackers learn nothing
        $error = "Invalid username or password.";
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Log in</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: "Segoe UI", Arial, sans-serif; background: #0f1117; color: #e6e6e6; min-height: 100vh; }
        a { color: #f5c518; }

        header { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px;
                 padding: 18px 40px; background: #14161e; border-bottom: 1px solid #262a36; }
        .logo { font-size: 22px; font-weight: 700; color: #fff; text-decoration: none; }
        .logo span { color: #f5c518; }
        nav a { color: #b8bccb; text-decoration: none; margin-left: 24px; font-size: 15px; }
        nav a:hover, nav a.current { color: #fff; }
        nav a.btn-add { background: #f5c518; color: #111; padding: 8px 16px; border-radius: 20px; font-weight: 600; }

        .hero { padding: 45px 40px 25px; text-align: center; background: linear-gradient(180deg, #1b1f2b 0%, #0f1117 100%); }
        .hero h1 { font-size: 38px; color: #fff; }
        .hero p { color: #9aa0b1; margin-top: 6px; }

        main { max-width: 1000px; margin: 0 auto; padding: 20px 25px 60px; }

        .card { background: #181b24; border: 1px solid #262a36; border-radius: 14px; padding: 28px 30px;
                max-width: 440px; margin: 0 auto; box-shadow: 0 10px 30px rgba(0,0,0,.35); }
        .card form { display: flex; flex-direction: column; }
        label { font-weight: 600; font-size: 14px; color: #c9cde0; margin: 16px 0 6px; }
        input { font: inherit; font-size: 15px; padding: 10px 12px; background: #0f1117; color: #e6e6e6;
                border: 1px solid #333849; border-radius: 8px; width: 100%; }
        input:focus { outline: none; border-color: #f5c518; }
        .hint { color: #8d93a5; font-size: 13px; margin-top: 5px; }

        .alert { padding: 12px 16px; border-radius: 10px; margin-bottom: 8px; font-size: 14px; }
        .alert-error { background: #3a1515; color: #ffa8a8; border: 1px solid #c92a2a; }
        .alert-success { background: #12301d; color: #8ce99a; border: 1px solid #2b8a3e; }
        ul.alert { padding-left: 34px; }

        .captcha { display: flex; align-items: center; gap: 12px; margin-bottom: 8px; }
        .captcha img { border-radius: 6px; border: 1px solid #333849; }
        .link-btn { background: none; border: none; color: #f5c518; font: inherit; font-size: 14px; cursor: pointer; }

        .btn { display: inline-block; font: inherit; font-size: 15px; font-weight: 600; padding: 11px 20px;
               border-radius: 8px; border: 1px solid transparent; cursor: pointer; text-decoration: none;
               margin-top: 24px; background: #f5c518; color: #111; }
        .btn:hover { background: #ffd84d; }
        .switch { margin-top: 18px; color: #8d93a5; font-size: 14px; text-align: center; }

        footer { text-align: center; color: #5c6275; font-size: 13px; padding: 20px; }
    </style>
</head>
<body>

<header>
    <a class="logo" href="5cs045-task1-2582013.php">🎬 Movie<span>DB</span></a>
    <nav>
        <a href="5cs045-task1-2582013.php">All movies</a>
        <a href="search.php">🔍 Search</a>
        <a class="current" href="login.php">Log in</a>
        <a class="btn-add" href="register.php">Register</a>
    </nav>
</header>

<section class="hero">
    <h1>Log in</h1>
    <p>Log in to add, edit and delete movies</p>
</section>

<main>
    <div class="card">
        <?php if ($justRegistered): ?>
            <p class="alert alert-success">Account created – you can log in now.</p>
        <?php endif; ?>
        <?php if ($error): ?>
            <p class="alert alert-error"><?= htmlspecialchars($error) ?></p>
        <?php endif; ?>

        <form method="post" action="login.php">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION["csrf_token"]) ?>">

            <label for="username">Username</label>
            <input type="text" id="username" name="username" maxlength="30" required autocomplete="username"
                   value="<?= htmlspecialchars($username) ?>">

            <label for="password">Password</label>
            <input type="password" id="password" name="password" required autocomplete="current-password">

            <label for="captcha">Type the characters you see</label>
            <div class="captcha">
                <img src="captcha.php" id="captcha-img" alt="CAPTCHA code" width="160" height="50">
                <button type="button" class="link-btn" id="captcha-refresh">↻ New code</button>
            </div>
            <input type="text" id="captcha" name="captcha" maxlength="5" required autocomplete="off">
            <button type="submit" class="btn">Log in</button>
        </form>
        <p class="switch">No account yet? <a href="register.php">Register here</a></p>
    </div>
</main>

<footer>5CS045 Full Stack Development &middot; Student 2582013</footer>

<script>
// "New code" button: loads a fresh CAPTCHA image (the ?r= number stops the browser using a cached one)
document.getElementById("captcha-refresh").addEventListener("click", function () {
    document.getElementById("captcha-img").src = "captcha.php?r=" + Date.now();
    document.getElementById("captcha").value = "";
});
</script>
</body>
</html>