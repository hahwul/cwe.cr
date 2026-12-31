require "../src/cwe"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

private def run_case(op, fixture, size)
  nodes = Array.new(size) do |i|
    edges = [] of CWE::Related
    if i > 0
      parent = fixture == "tree" ? (i - 1) // 2 : i - 1
      edges << CWE::Related.new("ChildOf", parent + 1, 1000) unless fixture == "inverse"
      edges << CWE::Related.new("ChildOf", parent + 1, 1003) if fixture == "multi"
      edges << CWE::Related.new("ChildOf", 1, 1000) if fixture == "shared"
    end
    edges << CWE::Related.new("ParentOf", i + 2, 1000) if fixture == "inverse" && i + 1 < size
    level = i == 0 ? CWE::Abstraction::Pillar : CWE::Abstraction::Base
    CWE::Weakness.new(i + 1, "Node #{i}", level, related_weaknesses: edges)
  end
  catalog = CWE::Catalog.new("1", "today", nodes)
  case op
  when "index"       then measure { CWE::Catalog.new("1", "today", nodes).children_of(1).size }
  when "ancestors"   then measure { catalog.ancestors_of(size, max_depth: size).map(&.id) }
  when "descendants" then measure { catalog.descendants_of(1, 1000, size).map(&.id) }
  when "pillar"      then measure { nodes.sum { |w| catalog.pillar_of(w.id).try(&.id) || 0 } }
  when "parents"     then measure { nodes.sum { |w| catalog.parents_of(w.id).size } }
  else                    raise "Unknown operation"
  end
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end
