<?php
// A05 — SQL injection: user input interpolated into the query
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM users WHERE id = $id");

// A05 — Prepared statement with a variable interpolated in (defeats the point)
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = $id");

// A05 — Reflected XSS: raw user input echoed to the page
echo $_GET['name'];

// A05 — Shell command execution with user input
system($_GET['cmd']);

// A01 — Local file inclusion from user input
include($_GET['page']);

// A08 — Unserializing user input (PHP object injection)
$data = unserialize($_POST['data']);

// A04 — Weak hash for a password
$hash = md5($password);

// A01 — extract() lets request data overwrite variables
extract($_POST);

// A01 — Open redirect to an attacker-controlled URL
header("Location: " . $_GET['url']);
