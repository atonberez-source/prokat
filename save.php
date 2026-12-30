<?php
// Принимает настройки из admin.html и записывает shop.json рядом с сайтом.
// Пароль владельца лежит в admin-config.php (образец: admin-config.sample.php).

const MAX_BYTES = 5000000;
const MIN_PASSWORD = 10;
const MAX_FAILS = 5;
const LOCK_SECONDS = 900;
const GUARD_HEAD = "<?php exit; ?>\n";

ini_set('display_errors', '0');
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function answer($status, $body)
{
    http_response_code($status);
    echo json_encode($body);
    exit;
}

$config = is_file(__DIR__ . '/admin-config.php') ? include __DIR__ . '/admin-config.php' : null;
$password = is_array($config) && isset($config['password']) ? (string) $config['password'] : '';
$ready = (int) preg_match_all('/./us', $password) >= MIN_PASSWORD;

if ($_SERVER['REQUEST_METHOD'] === 'GET') answer(200, ['publish' => true, 'ready' => $ready]);
if ($_SERVER['REQUEST_METHOD'] !== 'POST') answer(405, ['error' => 'method']);
if (!$ready) answer(503, ['error' => 'setup']);

$raw = file_get_contents('php://input', false, null, 0, MAX_BYTES + 1);
if ($raw === false || strlen($raw) > MAX_BYTES) answer(413, ['error' => 'size']);
$request = json_decode($raw, true);
if (!is_array($request) || !isset($request['password']) || !is_string($request['password'])) answer(400, ['error' => 'format']);

// Неудачные попытки считаются по адресу: после пяти – пауза на 15 минут.
$guard = fopen(__DIR__ . '/admin-attempts.php', 'c+');
if (!$guard || !flock($guard, LOCK_EX)) answer(500, ['error' => 'write']);
$tries = json_decode((string) substr((string) stream_get_contents($guard), strlen(GUARD_HEAD)), true);
$now = time();
$tries = array_filter(is_array($tries) ? $tries : [], function ($try) use ($now) {
    return $now - $try['at'] < LOCK_SECONDS;
});
$who = hash('sha256', isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '');
$failed = isset($tries[$who]) ? $tries[$who]['n'] : 0;
if ($failed >= MAX_FAILS) answer(429, ['error' => 'locked']);

$correct = hash_equals($password, $request['password']);
if ($correct) unset($tries[$who]);
else $tries[$who] = ['n' => $failed + 1, 'at' => $now];
ftruncate($guard, 0);
rewind($guard);
fwrite($guard, GUARD_HEAD . json_encode($tries));
fflush($guard);
if (!$correct) answer(403, ['error' => 'password']);

$settings = isset($request['settings']) ? $request['settings'] : null;
if (!is_array($settings) || !isset($settings['name'], $settings['items']) || !is_array($settings['items'])
    || count($settings['items']) < 1 || count($settings['items']) > 6) {
    answer(400, ['error' => 'format']);
}
$json = json_encode($settings, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT);
if ($json === false) answer(400, ['error' => 'format']);

// Сначала во временный файл, потом переименование: посетитель не увидит половину файла.
$target = __DIR__ . '/shop.json';
$temp = __DIR__ . '/shop.json.tmp';
if (is_file($target)) copy($target, __DIR__ . '/shop.previous.json');
if (file_put_contents($temp, $json) !== strlen($json) || !rename($temp, $target)) answer(500, ['error' => 'write']);
answer(200, ['saved' => true]);
