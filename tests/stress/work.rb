# A long day in Ruby. It prints the same everywhere.
require 'json'; require 'digest'; require 'zlib'; require 'tmpdir'; require 'socket'; require 'openssl'; require 'set'; require 'stringio'; require 'open3'; require 'time'; require 'yaml'; require 'erb'
$stdout.sync = true
a = (1..20000).map { |i| (i * 7919) % 10007 }
puts a.sort.each_slice(5000).map(&:sum).inspect, a.group_by { |x| x % 7 }.transform_values(&:size).sort.to_h
puts Digest::SHA256.hexdigest(a.to_json)[0, 20], Zlib.gunzip(Zlib.gzip('abc' * 1000)).size, Zlib.crc32('x' * 1000)
class Point
  include Comparable
  attr_reader :x
  def initialize(x) = @x = x
  def <=>(o) = x <=> o.x
  def method_missing(n, *v) = n.to_s.end_with?('?') ? "#{n} #{v}" : super
  def respond_to_missing?(n, _ = false) = n.to_s.end_with?('?')
end
puts [Point.new(3), Point.new(1)].min.x, Point.new(1).odd?(2), Point.new(2).between?(Point.new(1), Point.new(3))
begin; Point.new(1).nope; rescue NoMethodError => e; puts e.name; end
f = Fiber.new { |x| loop { x = Fiber.yield(x * 2) } }; puts f.resume(4), f.resume(5)
e = Enumerator.new { |y| a, b = 0, 1; loop { y << a; a, b = b, a + b } }; puts e.lazy.select(&:even?).first(8).inspect, (3**200).to_s.size, 7.fdiv(3).round(5), Rational(3, 6), 10.pow(100, 1_000_007)
q = Queue.new; t = 4.times.map { |i| Thread.new { 50.times { q << i } } }; t.each(&:join); puts q.size
m = Mutex.new; c = ConditionVariable.new; ok = false; w = Thread.new { m.synchronize { c.wait(m) until ok; :woke } }; m.synchronize { ok = true; c.signal }; puts w.value
Dir.mktmpdir do |d|
  File.write("#{d}/ä.txt", "zeile\n" * 100); FileUtils.mkdir_p("#{d}/x/y"); File.symlink('ä.txt', "#{d}/l")
  puts Dir.glob('**/*', base: d).sort.inspect, File.foreach("#{d}/l").count, File.stat("#{d}/l").size, File.lstat("#{d}/l").symlink?
  File.open("#{d}/b", 'w+b') { |o| o.write([1, 2, 3].pack('Nnv')); o.seek(4); puts o.read(2).unpack1('n') }
end
s = TCPServer.new('127.0.0.1', 0); th = Thread.new { x = s.accept; x.puts x.gets.reverse.strip; x.close }; k = TCPSocket.new('127.0.0.1', s.addr[1]); k.puts 'hello'; puts k.gets; th.join
key = OpenSSL::PKey::EC.generate('prime256v1'); puts key.verify('SHA256', key.sign('SHA256', 'm'), 'm'); z = OpenSSL::Cipher.new('aes-128-cbc').encrypt; z.key = 'k' * 16; z.iv = 'i' * 16; puts (z.update('text') + z.final).unpack1('H*')
o, st = Open3.capture2e('sh', '-c', 'cat; echo err >&2; exit 4', stdin_data: 'in '); puts o, st.exitstatus
r, wr = IO.pipe; pid = fork { r.close; wr.puts "child #{Process.ppid == $$}"; exit! 6 }; wr.close; puts r.read; Process.wait(pid); puts $?.exitstatus
trap('USR1') { puts 'signal' }; Process.kill('USR1', $$); sleep 0.05
puts 'x1y22'.gsub(/([a-z])(?<n>\d+)/) { "<#{$~[:n]}>" }, 'äöü'.upcase, 'ß'.bytes.inspect, 'abc'.tr('a-c', 'A-C'), format('%05.1f|%-4s|%+d|%#x', 3.14159, 'a', 5, 255), 'e' * 3 <=> 'f'
puts Time.at(86400).utc.iso8601, Time.utc(2026, 2, 28).+(86400).strftime('%A %j'), { 'a' => [1, nil, 'x'] }.to_yaml, ERB.new('<% 3.times do |i| %><%= i %>,<% end %>').result
def deep(n) = deep(n + 1)
begin; deep(0); rescue SystemStackError => e; puts e.class; end
got = case { k: [1, { z: 2 }] }
      in { k: [Integer => n, { z: }] } then n + z
      end
puts eval('[1, 2, 3].sum { _1 * 2 }'), ObjectSpace.each_object(Class).count > 500, got
x = 200_000.times.map { |i| i.to_s }; x = nil; GC.start; puts GC.count > 1; at_exit { puts 'bye' }; exit 10
