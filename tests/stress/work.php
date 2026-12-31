<?php
// A long day in PHP. It prints the same everywhere.
declare(strict_types=1);
enum Suit: string { case Hearts = 'H'; case Spades = 'S'; public function red(): bool { return $this === self::Hearts; } }
abstract class Shape { public function __construct(protected readonly float $a) {} abstract public function area(): float; public function __toString(): string { return static::class . sprintf(' %.3f', $this->area()); } }
final class Round extends Shape { public function area(): float { return M_PI * $this->a ** 2; } }
echo new Round(2.0), ' ', Suit::from('H')->name, ' ', var_export(Suit::Spades->red(), true), "\n";
$a = []; for ($i = 0; $i < 20000; $i++) $a[] = ($i * 7919) % 10007; sort($a); echo array_sum(array_slice($a, 100, 50)), ' ', count(array_unique($a)), ' ', hash('sha256', serialize($a)), "\n";
function gen(int $n) { for ($i = 0; $i < $n; $i++) { $x = yield $i => $i * $i; if ($x) echo "got $x\n"; } return 'end'; }
$g = gen(4); echo $g->current(), ' '; $g->send('word'); while ($g->valid()) { echo $g->key(), '=', $g->current(), ' '; $g->next(); } echo $g->getReturn(), "\n";
echo json_encode(['ä' => [1.5, null, true], 'o' => new ArrayObject([1])], JSON_UNESCAPED_UNICODE), ' ', json_decode('{"a":{"b":[1,2]}}')->a->b[1], "\n";
try { json_decode('{', flags: JSON_THROW_ON_ERROR); } catch (JsonException $e) { echo $e->getMessage(), "\n"; }
$d = sys_get_temp_dir() . '/work-php-' . getmypid(); mkdir($d); file_put_contents("$d/a", str_repeat("zeile\n", 500)); echo filesize("$d/a"), ' ', count(file("$d/a")), ' ', md5_file("$d/a"), "\n";
$f = gzopen("$d/z.gz", 'w9'); gzwrite($f, str_repeat('abc', 5000)); gzclose($f); echo strlen(file_get_contents("compress.zlib://$d/z.gz")), "\n"; array_map('unlink', glob("$d/*")); rmdir($d); var_dump(is_dir($d));
preg_match_all('/(?<l>[a-z])(\d+)/', 'a1 b22 c333', $m); echo implode(',', $m['l']), ' ', preg_replace_callback('/\d+/', fn($x) => (string)strlen($x[0]), 'a1 b22 c333'), "\n";
$p = proc_open(['sh', '-c', 'read x; echo got $x; exit 3'], [['pipe', 'r'], ['pipe', 'w']], $q); fwrite($q[0], "it\n"); fclose($q[0]); echo stream_get_contents($q[1]), proc_close($p), "\n";
$s = stream_socket_server('tcp://127.0.0.1:0'); $c = stream_socket_client('tcp://' . stream_socket_get_name($s, false)); $o = stream_socket_accept($s); fwrite($c, "hello\n"); fwrite($o, strrev(trim(fgets($o))) . "\n"); echo fgets($c);
$k = hash_pbkdf2('sha256', 'pw', 'salt', 1000, 32); $t = ''; $e = openssl_encrypt('secret', 'aes-256-gcm', hex2bin(str_repeat('11', 32)), 0, str_repeat("\0", 12), $t); echo $k, ' ', $e, ' ', bin2hex($t), "\n";
$fib = new Fiber(function (int $x): int { $y = Fiber::suspend($x * 2); return $x + $y; }); echo $fib->start(21), ' '; $fib->resume(5); echo $fib->getReturn(), "\n";
try { intdiv(1, 0); } catch (DivisionByZeroError $e) { echo get_class($e), ' '; } finally { echo "finally\n"; } try { (function (int $x) {})('5'); } catch (TypeError $e) { echo substr($e->getMessage(), 0, 30), "\n"; }
$x = new DateTimeImmutable('2026-02-28 23:30', new DateTimeZone('Europe/Zurich')); echo $x->add(new DateInterval('PT1H'))->format('c D'), ' ', $x->setTimezone(new DateTimeZone('UTC'))->format('H:i'), "\n";
$z = new SplPriorityQueue; foreach ([3, 9, 5] as $n) $z->insert("n$n", $n); echo $z->extract(), ' ', PHP_INT_MAX + 1, ' ', 0.1 + 0.2, ' ', 7 <=> 3, ' ', '10' == '1e1' ? 'same' : 'other', ' ', number_format(1234567.891, 2), "\n";
$t0 = 0; for ($i = 0; $i < 300000; $i++) { $t0 = ($t0 * 31 + $i) & 0xffffffff; } echo $t0, ' ', similar_text('World', 'Word'), ' ', levenshtein('kitten', 'sitting'), ' ', soundex('Robert'), ' ', metaphone('Thompson'), "\n";
$dom = simplexml_load_string('<a><b n="1">x</b><b n="2"/></a>') ?: null; echo $dom ? count($dom->b) . $dom->b[1]['n'] : 'none', "\n"; register_shutdown_function(function () { echo "bye\n"; }); exit(13);
