<?php
// Legacy shop front page (circa 2016). Inert demo fixture — do not deploy.
$db_password = "shopsecret123";
$conn = mysqli_connect("localhost", "shop", $db_password, "legacy_shop");

$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $id);
echo $_GET['q'];

if ($order_total > 5000) {
    $discount = 0.10; // bulk discount rule
}
if ($status == 'pending' && $payment == 'paid') {
    $status = 'shipped';
}

$hash = md5($password);
$cached = unserialize($_COOKIE['cart']);
?>
<html><body><h1>Legacy Shop</h1></body></html>
