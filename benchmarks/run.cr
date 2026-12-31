require "../src/cwe"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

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
  if op.in?({"depth-1", "depth-2", "depth-4", "depth-8", "depth-16"})
    return run_batch_case(op, fixture, size)
  end

  if op.in?({"names", "short", "extended", "nuance", "aliases"})
    return run_extended_case(op, fixture, size)
  end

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

private def run_extended_case(op, fixture, size)
  nodes = Array.new(size) do |i|
    text = case fixture
           when "front"   then "Example with several additional words #{i}"
           when "tail"    then "A long description for entry #{i} with an EXAMPLE"
           when "absent"  then "Description for an unrelated item #{i}"
           when "sparse"  then i % 10 == 0 ? "eXaMpLe #{i}" : "Other #{i}"
           when "unicode" then "Élément #{i} Example"
           else                raise "Unknown text"
           end
    name = op == "names" ? text : "Node #{i}"
    aliases = op == "aliases" ? [CWE::AlternateTerm.new("Alias", text)] : [] of CWE::AlternateTerm
    CWE::Weakness.new(i + 1, name, description: op == "short" ? text : nil, extended_description: op == "extended" ? text : nil, technical_nuance: op == "nuance" ? text : nil, alternate_terms: aliases)
  end
  catalog = CWE::Catalog.new("1", "today", nodes)
  if op == "names"
    measure { catalog.search_by_name(" EXample ").map(&.id) }
  else
    measure { catalog.search(" EXample ").map(&.id) }
  end
end

private def run_batch_case(op, fixture, size)
  depth = op.lchop("depth-").to_i
  nodes = Array.new(size + depth) do |i|
    edges = [] of CWE::Related
    if i > 0
      parent = Math.min(i, depth)
      if fixture != "inverse"
        edges << CWE::Related.new("ChildOf", parent, 1000)
        edges << CWE::Related.new("ChildOf", parent, 1003) if fixture == "two-views"
      end
    end
    if fixture == "inverse"
      if i + 1 < depth
        edges << CWE::Related.new("ParentOf", i + 2, 1000)
      elsif i + 1 == depth
        size.times { |k| edges << CWE::Related.new("ParentOf", depth + k + 1, 1000) }
      end
    end
    level = i.zero? && fixture != "no-pillar" ? CWE::Abstraction::Pillar : CWE::Abstraction::Base
    CWE::Weakness.new(i + 1, "Record #{i}", level, related_weaknesses: edges)
  end
  catalog = CWE::Catalog.new("1", "today", nodes)
  if fixture == "string-id"
    labels = Array.new(size) { |i| "CWE-#{i + depth + 1}" }
    measure { labels.map { |id| catalog.pillar_of(id).try(&.id) } }
  else
    measure { Array.new(size) { |i| catalog.pillar_of(i + depth + 1).try(&.id) } }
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
