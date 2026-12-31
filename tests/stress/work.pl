# A long day in Perl. It prints the same everywhere.
use strict; use warnings; use utf8;
use Data::Dumper; use Digest::SHA qw(sha256_hex); use Digest::MD5 qw(md5_hex); use MIME::Base64; use Time::Local; use File::Temp qw(tempdir);
use File::Find; use Socket; use IO::Handle; use IO::Select; use List::Util qw(sum reduce first shuffle); use Encode; use Storable qw(dclone); use POSIX ();
binmode STDOUT, ':raw:utf8'; $| = 1; $Data::Dumper::Sortkeys = 1; $Data::Dumper::Indent = 1;
my %n; my $x = 42; for (1 .. 30000) { $x = ($x * 16807) % 2147483647; $n{ $x % 97 }++ }
print join(' ', map { "$_:$n{$_}" } (sort { $n{$b} <=> $n{$a} || $a <=> $b } keys %n)[0 .. 5]), "\n";
print sha256_hex(join ',', map { $n{$_} } sort { $a <=> $b } keys %n), ' ', md5_hex('x' x 100000), "\n";
print encode_base64(pack('NnCa4w', 1 << 20, 513, 7, 'ab', 300), ''), ' ', join('|', unpack('(A2)*', 'aabbc')), "\n";
print Dumper({ list => [1, 'two', undef], in => { k => \'ref' }, re => qr/a.b/i });
my $t = 'key = value; other= "a b" ;n =3'; my %h = $t =~ /(\w+)\s*=\s*("[^"]*"|[^;\s]+)/g; print join(',', map { "$_>$h{$_}" } sort keys %h), "\n";
my $re = qr/(\((?:[^()]++|(?1))*\))/; print "$1\n" if 'f(a(b)c)(d' =~ $re; (my $c = 'hello world') =~ s/(\w+)/\u$1/g; print "$c\n"; print scalar reverse('äöü'), length('äöü'), "\n";
print POSIX::strftime('%Y-%m-%d', gmtime(timegm(0, 0, 0, 29, 1, 2024))), sprintf(' %.15g %e %s %b', 0.1 + 0.2, 12345.678, 1e21, 10), "\n";
my $d = tempdir(CLEANUP => 1); for my $i (1 .. 5) { mkdir "$d/s$i"; open my $f, '>:utf8', "$d/s$i/f" or die; print $f "zeile $i ß\n" x $i; close $f }
my $s = 0; find(sub { $s += -s if -f }, $d); print "$s\n"; open my $f, '+<', "$d/s5/f" or die; seek $f, -5, 2; read $f, my $e, 5; print length $e, ' ', tell $f, "\n"; close $f;
local $@; eval { die { code => 7 } }; print $@->{code}, "\n"; eval { my $z = 0; my $q = 1 / $z }; print $@ =~ /^(Illegal division by zero)/, "\n";
socketpair(my $up, my $down, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die; $up->autoflush; $down->autoflush;
my $p = fork; if (!$p) { close $up; while (<$down>) { print $down scalar(reverse(substr $_, 0, -1)), "\n" } POSIX::_exit(4) }
close $down; print $up "message $_\n" for 1 .. 3; print scalar <$up> for 1 .. 3; close $up; waitpid $p, 0; print $? >> 8, "\n";
pipe(my $r, my $w); if (!($p = fork)) { close $r; print $w $_ x 1000 for 'a' .. 'z'; close $w; POSIX::_exit(0) } close $w; my $all = join '', <$r>; waitpid $p, 0; print length $all, "\n";
local $SIG{ALRM} = sub { die "late\n" }; eval { alarm 1; select undef, undef, undef, 5; alarm 0 }; print $@;
local $SIG{CHLD} = 'DEFAULT'; my @out = `echo one; echo two; exit 3`; print scalar(@out), ' ', $? >> 8, "\n"; open my $sort, '|-', 'sort -r' or die; print $sort "$_\n" for 1 .. 3; close $sort;
{ package Animal; sub new { my ($c, %a) = @_; bless {%a}, $c } sub say { my $s = shift; ref($s) . ' ' . $s->{n} . ' ' . $s->sound } package Dog; our @ISA = 'Animal'; sub sound { 'wau' } sub DESTROY { print "gone\n" } }
{ my $o = Dog->new(n => 'Rex'); print $o->say, "\n"; print Dog->can('say') ? 1 : 0, "\n" }
my $k = dclone({ a => [1, 2, 3] }); push @{ $k->{a} }, 4; print sum(@{ $k->{a} }), ' ', (reduce { $a * $b } 1 .. 10), ' ', first { $_ > 3 } @{ $k->{a} }; print "\n";
my @m = map { my $i = $_; [map { $i * $_ } 1 .. 40] } 1 .. 40; my $tr = 0; for my $i (0 .. 39) { for my $j (0 .. 39) { $tr += $m[$i][$_] * $m[$_][$j] for 0 .. 39 } } print "$tr\n";
format STDOUT =
@<<<<< @>>>>> @##.##
'left', 'right', 3.14159
.
write; print decode('UTF-8', "\xc3\xa9"), ' ', join('.', map { ord } split //, encode('UTF-16LE', '€')), "\n"; exit 8;
