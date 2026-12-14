<?php
// A05 — Prepared statement with a bound parameter, not string building
$stmt = $conn->prepare("SELECT * FROM users WHERE id = ?");
$stmt->bind_param("i", $_GET['id']);
$stmt->execute();

// A05 — Output escaped before echoing
echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');

// A01 — Include from an allow-list, never from user input
$pages = ['home' => 'pages/home.php', 'about' => 'pages/about.php'];
$page = $_GET['page'] ?? 'home';
if (isset($pages[$page])) {
    include($pages[$page]);
}

// A08 — JSON instead of unserialize()
$data = json_decode($_POST['data'], true);

// A04 — Passwords hashed with Argon2 via password_hash()
$hash = password_hash($password, PASSWORD_ARGON2ID);

// A01 — Redirects only to known local paths
header("Location: /dashboard");
