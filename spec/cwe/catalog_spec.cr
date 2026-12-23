require "../spec_helper"

# Wrap a list of weakness hashes in an otherwise well-formed Catalog document,
# so the graph specs below can be asserted against a hierarchy small enough to
# reason about.
private def catalog_doc(weaknesses, **rest)
  {
    "catalog_version" => "1.0",
    "generated_at"    => "2026-01-01T00:00:00Z",
    "weaknesses"      => weaknesses,
  }.merge(rest.to_h.transform_keys(&.to_s)).to_json
end

private def child_of(id, view = 1000, ordinal = nil)
  {"nature" => "ChildOf", "cwe_id" => id, "view_id" => view, "ordinal" => ordinal}
end

describe CWE::Catalog do
  it "visits shared neighbors once in breadth-first order within the depth and view" do
    cat = CWE::Catalog.from_json(catalog_doc([
      {"id" => 1, "name" => "Leaf", "related_weaknesses" => [child_of(2), child_of(3, 700)]},
      {"id" => 2, "name" => "A", "related_weaknesses" => [child_of(4)]},
      {"id" => 3, "name" => "B", "related_weaknesses" => [child_of(4)]},
      {"id" => 4, "name" => "Root"},
    ]))
    cat.ancestors_of(1).map(&.id).should eq([2, 3, 4])
    cat.ancestors_of(1, view_id: 1000).map(&.id).should eq([2, 4])
    cat.descendants_of(4).map(&.id).should eq([2, 3, 1])
    cat.descendants_of(4, max_depth: 1).map(&.id).should eq([2, 3])
    cat.descendants_of(4, max_depth: 0).should be_empty
    cat.descendants_of(4).clear
    cat.children_of(4).clear
    cat.descendants_of(4).map(&.id).should eq([2, 3, 1])
    cat.descendants_of(4, view_id: 700).should be_empty
    cat.descendants_of(UInt64::MAX).should be_empty
  end

  describe "#pillar_of" do
    it "prefers Research over other primary edges and keeps declaration order on ties" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "Leaf", "related_weaknesses" => [child_of(2, 700, "Primary"), child_of(4), child_of(3)]},
        {"id" => 2, "name" => "Other", "abstraction" => "Pillar"},
        {"id" => 3, "name" => "Second", "abstraction" => "Pillar"},
        {"id" => 4, "name" => "First", "abstraction" => "Pillar"},
      ]))
      cat.pillar_of(1).try(&.id).should eq(4)
    end

    it "revisits a node when a shorter route leaves enough depth to reach a Pillar" do
      entries = (1..34).map do |id|
        relations = [] of CWE::Related
        relations << CWE::Related.new("ChildOf", id + 1, 1000, "Primary") if id < 34
        relations << CWE::Related.new("ChildOf", 33, 1000) if id == 1
        abstraction = id == 34 ? CWE::Abstraction::Pillar : CWE::Abstraction::Class
        CWE::Weakness.new(id, "Entry #{id}", abstraction: abstraction, related_weaknesses: relations)
      end
      CWE::Catalog.new("test", "", entries).pillar_of(1).try(&.id).should eq(34)
    end

    # Bug: the walk merged the `ChildOf` edges of *every* view and then picked
    # whichever Pillar happened to sit last in the BFS result. MITRE places the
    # Pillar tier only in the Research view (1000) and marks one parent per
    # entry `Primary`, so the merged walk answered with a pillar from a
    # different hierarchy for 188 of the 944 embedded entries.
    it "ignores edges borrowed from a non-Research view" do
      # CWE-15 is ChildOf CWE-642 in view 1000 and ChildOf CWE-20 in view 700
      # (7 Pernicious Kingdoms). Following the 7PK edge landed on CWE-707.
      CWE.find!(15).parent_relations.map { |r| {r.cwe_id, r.view_id} }
        .should eq([{642, 1000}, {610, 1000}, {20, 700}])
      CWE.pillar_of(15).try(&.id).should eq(664)
    end

    it "follows the Primary ordinal when Research-view parents disagree" do
      # CWE-13 -> 260 -> 522, and CWE-522 is ChildOf CWE-1390 (Primary) and
      # CWE-668 (secondary) in the same view; the two reach different pillars.
      CWE.find!(522).parent_relations
        .select { |r| r.view_id == 1000 }
        .map { |r| {r.cwe_id, r.primary?} }
        .should eq([{1390, true}, {668, false}])
      CWE.pillar_of(522).try(&.id).should eq(284)
      CWE.pillar_of(13).try(&.id).should eq(284)
    end

    it "matches MITRE's Research view on entries with a single chain" do
      CWE.pillar_of(79).try(&.id).should eq(707) # -> 74 -> 707
      CWE.pillar_of(41).try(&.id).should eq(664) # -> 706 -> 664
      CWE.pillar_of(14).try(&.id).should eq(435) # -> 733 -> 1038 -> 435
    end

    it "resolves a genuine Pillar for every entry in the catalog" do
      # Deprecated entries sit outside the hierarchy (see weakness_spec).
      unresolved = CWE.all.reject(&.deprecated?).reject do |w|
        CWE.pillar_of(w.id).try(&.abstraction) == CWE::Abstraction::Pillar
      end
      # CWE 5.0 deprecated CWE-377 but still lists CWE-378 and CWE-379 as its
      # only children in the Research view, so their walk tops out there.
      unresolved.map(&.id).should eq([378, 379])
      CWE.pillar_of(378).try(&.id).should eq(377)
    end

    it "returns the entry itself when it is already a Pillar" do
      CWE.with_abstraction(CWE::Abstraction::Pillar).each do |p|
        CWE.pillar_of(p.id).should be(p)
      end
    end

    it "falls back to the most distant ancestor when no Pillar is reachable" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "Leaf", "abstraction" => "Variant",
         "related_weaknesses" => [child_of(2, ordinal: "Primary")]},
        {"id" => 2, "name" => "Top", "abstraction" => "Class"},
      ]))
      cat.pillar_of(1).try(&.id).should eq(2)
    end

    it "terminates on a cycle instead of recursing forever" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "A", "abstraction" => "Base",
         "related_weaknesses" => [child_of(2, ordinal: "Primary")]},
        {"id" => 2, "name" => "B", "abstraction" => "Class",
         "related_weaknesses" => [child_of(1, ordinal: "Primary")]},
      ]))
      cat.pillar_of(1).try(&.id).should eq(2)
      cat.pillar_of(2).try(&.id).should eq(1)
      cat.ancestors_of(1).map(&.id).should eq([2, 1])
    end

    it "still finds a Pillar that only a secondary branch reaches" do
      # The Primary chain tops out at a Class; the walk must fall through to
      # the secondary edge rather than give up on the first branch.
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "Leaf", "abstraction" => "Variant",
         "related_weaknesses" => [child_of(2, ordinal: "Primary"), child_of(3)]},
        {"id" => 2, "name" => "Dead end", "abstraction" => "Class"},
        {"id" => 3, "name" => "Root", "abstraction" => "Pillar"},
      ]))
      cat.pillar_of(1).try(&.id).should eq(3)
    end
  end

  describe "#children_of" do
    it "resolves ParentOf and ChildOf in both directions without duplicates" do
      parent = CWE::Weakness.new(1, "Parent", related_weaknesses: [
        CWE::Related.new("ParentOf", 2, 1000),
        CWE::Related.new("ParentOf", 3, 1000),
      ])
      child = CWE::Weakness.new(2, "Child", related_weaknesses: [CWE::Related.new("ChildOf", 1, 1000)])
      inverse_only = CWE::Weakness.new(3, "Inverse only")
      cat = CWE::Catalog.new("test", "", [parent, child, inverse_only])
      cat.children_of(1, view_id: 1000).map(&.id).should eq([2, 3])
      cat.parents_of(2).map(&.id).should eq([1])
      cat.parents_of(3, view_id: 1000).map(&.id).should eq([1])
      cat.children_of(1, view_id: 1003).should be_empty
    end

    it "keeps the index consistent when callers modify relationship arrays" do
      relations = [CWE::Related.new("ChildOf", 1, 1000)]
      child = CWE::Weakness.new(2, "Child", related_weaknesses: relations)
      cat = CWE::Catalog.new("test", "", [CWE::Weakness.new(1, "Parent"), child])
      relations.clear
      child.related_weaknesses.clear
      cat.parents_of(2).map(&.id).should eq([1])
      cat.children_of(1).map(&.id).should eq([2])
    end

    # Bug: the children index is keyed by `ChildOf` target, and `children_of`
    # read it without checking the target exists — so a dangling edge resolved
    # in one direction (`children_of`) but not the other (`parents_of`).
    it "reports a miss for an id that is not in the catalog" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 79, "name" => "Orphan", "related_weaknesses" => [child_of(999)]},
      ]))
      cat.find(999).should be_nil
      cat.parents_of(79).should be_empty
      cat.children_of(999).should be_empty
      cat.descendants_of(999).should be_empty
    end

    it "still resolves children for ids that are in the catalog" do
      CWE.children_of(79).map(&.id).should eq([80, 81, 83, 84, 85, 86, 87])
    end
  end

  describe ".from_json" do
    it "skips missing or invalid targets rather than linking them to zero" do
      cat = CWE::Catalog.from_json(<<-JSON)
        {"weaknesses":[{"id":0},{"id":1,"related_weaknesses":[{"nature":"ChildOf","cwe_id":"bad"}],
          "mapping_notes":{"suggestions":[{}]}}],"categories":[{"id":2,"members":[{"view_id":3}]}]}
        JSON
      cat.parents_of(1).should be_empty
      cat.member_entries_of(2).should be_empty
      cat.find!(1).mapping_notes.not_nil!.suggestions.should be_empty
    end

    it "keeps legacy example and history data when detailed rows are malformed" do
      cat = CWE::Catalog.from_json(<<-JSON)
        {"weaknesses":[{"id":1,"demonstrative_examples":[{"body_text":["Prose"],"example_code":[{"code":"print(1)"}],
          "reference_ids":["REF-1"],"entries":[{}],"references":[{}]}],
          "content_history":{"modification_count":9,"last_modification_date":"2026-10-28","modifications":[{}]}}]}
        JSON
      example = cat.find!(1).demonstrative_examples.first
      example.body_text.should eq(["Prose"])
      example.example_code.first.code.should eq("print(1)")
      example.reference_ids.should eq(["REF-1"])
      history = cat.find!(1).content_history.not_nil!
      history.modification_count.should eq(9)
      history.last_modification_date.should eq("2026-10-28")
    end

    it "keeps Category and View mapping policy prohibited with incomplete or conflicting notes" do
      cat = CWE::Catalog.from_json(<<-JSON)
        {"weaknesses":[],"categories":[{"id":1,"mapping_notes":{"usage":"Allowed"}}],
          "views":[{"id":2,"mapping_notes":{}}]}
        JSON
      cat.category!(1).mapping_usage.should eq(CWE::MappingUsage::Prohibited)
      cat.view!(2).mapping_usage.should eq(CWE::MappingUsage::Prohibited)
    end

    it "wraps a JSON syntax error in CWE::Error" do
      # Every other failure mode is already a CWE::Error; a caller should only
      # have to rescue the one type.
      ex = expect_raises(CWE::Error, /malformed CWE document/) do
        CWE::Catalog.from_json("{oops")
      end
      ex.cause.should be_a(JSON::ParseException)

      expect_raises(CWE::Error, /malformed CWE document/) do
        CWE::Catalog.from_json("")
      end
    end

    it "reads an empty string in a string list as absent" do
      cat = CWE::Catalog.from_json({
        "weaknesses"          => [{"id" => 1, "name" => "x", "background_details" => ["", "kept"]}],
        "external_references" => [{"reference_id" => "REF-1", "authors" => [""]}],
      }.to_json)
      cat.external_reference!("REF-1").authors.should be_empty
      cat.find!(1).background_details.should eq(["kept"])
    end

    it "accepts an IO as well as a String" do
      io = IO::Memory.new(catalog_doc([{"id" => 79, "name" => "From IO"}]))
      CWE::Catalog.from_json(io).find!(79).name.should eq("From IO")
    end
  end

  describe "instance API" do
    it "memoises the embedded catalog" do
      CWE::Catalog.default.should be(CWE::Catalog.default)
      CWE.catalog.should be(CWE::Catalog.default)
    end

    it "reports a count for each entity kind" do
      cat = CWE::Catalog.default
      cat.size.should eq(CWE.all.size)
      cat.category_count.should eq(CWE.categories.size)
      cat.view_count.should eq(CWE.views.size)
      cat.external_reference_count.should eq(CWE.external_references.size)
    end

    it "iterates every entry in numeric id order" do
      ids = [] of Int32
      CWE.each { |w| ids << w.id }
      ids.size.should eq(CWE.size)
      ids.should eq(ids.sort)
    end

    it "supports [] / []? on the catalog object" do
      cat = CWE::Catalog.default
      cat[79].id.should eq(79)
      cat["CWE-79"].id.should eq(79)
      cat[79]?.try(&.id).should eq(79)
      cat[999_999]?.should be_nil
      cat["nope"]?.should be_nil
      expect_raises(CWE::NotFoundError) { cat[999_999] }
      expect_raises(CWE::ParseError) { cat["nope"] }
    end

    it "exposes the generated_at stamp of the embedded blob" do
      CWE::Catalog.default.generated_at.should match(/\A\d{4}-\d{2}-\d{2}T/)
    end
  end

  describe "#members_of" do
    it "resolves implicit views from the embedded XML filters" do
      CWE.members_of(709).map(&.id).should eq([680, 690, 692])
      CWE.member_entries_of(2000).size.should eq(CWE.size + CWE.categories.size + CWE.views.size)
      CWE.member_entries_of(679).should be_empty
    end

    it "resolves grouping memberships declared by Member_Of" do
      links = [CWE::Category::Member.new(10, 10)]
      group = CWE::Category.new(11, "Grouping", members: [CWE::Category::Member.new(2, 10)], member_of: links)
      view = CWE::View.new(10, "View")
      cat = CWE::Catalog.new("test", "", [CWE::Weakness.new(2, "Weakness")], [group], [view])
      links.clear
      group.member_of.clear
      cat.member_entries_of(10).map(&.id).should eq([11])
      cat.members_of(10, resolve_categories: true).map(&.id).should eq([2])
    end
    it "resolves only Weakness members, skipping nested Categories" do
      # View 699 (Software Development) is assembled entirely out of
      # Categories, so there is nothing for members_of to resolve — the raw
      # edges are still reachable through View#members.
      view = CWE.view!(699)
      view.member_ids.should_not be_empty
      view.member_ids.all? { |m| !CWE.category(m).nil? }.should be_true
      CWE.members_of(699).should be_empty
    end

    it "returns an empty list for an id that is neither Category nor View" do
      CWE.members_of(79).should be_empty
    end
  end

  describe "#external_reference" do
    it "resolves bracketed citations and preserves distinct exact IDs" do
      CWE.external_reference!("[REF-1586]").should eq(CWE.external_reference!("REF-1586"))
      refs = [CWE::ExternalReference.new("2", title: "Numeric"),
              CWE::ExternalReference.new("REF-2", title: "Prefixed")]
      cat = CWE::Catalog.new("test", "", [] of CWE::Weakness, external_references: refs)
      cat.external_reference_count.should eq(2)
      cat.external_reference!("2").title.should eq("Numeric")
      cat.external_reference!("[REF-2]").title.should eq("Prefixed")
      cat.external_reference("ref_2").should be_nil
    end
  end

  describe "#search" do
    it "matches the extended description, not just name and description" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "Nothing here", "extended_description" => "a zibbleflux hazard"},
      ]))
      cat.search("zibbleflux").map(&.id).should eq([1])
      cat.search_by_name("zibbleflux").should be_empty
    end

    it "matches alternate terms and their descriptions" do
      cat = CWE::Catalog.from_json(catalog_doc([
        {"id" => 1, "name" => "Nothing here", "alternate_terms" => [
          {"term" => "Zibbleflux", "description" => "also called quaxing"},
        ]},
      ]))
      cat.search("zibbleflux").map(&.id).should eq([1])
      cat.search("QUAXING").map(&.id).should eq([1])
    end

    it "returns matches in numeric id order" do
      ids = CWE.search("injection").map(&.id)
      ids.should_not be_empty
      ids.should eq(ids.sort)
    end
  end

  describe "#external_reference" do
    it "exposes the full citation record" do
      ref = CWE.external_reference!("REF-1")
      ref.reference_id.should eq("REF-1")
      ref.title.should_not be_nil
      ref.url.should_not be_nil
      ref.authors.should_not be_empty
    end

    # cwec_v5.0.xml gives REF-1466 a single empty `<Author></Author>`; an
    # empty element names no one, so it must not become an author.
    it "never lists an empty author" do
      CWE.external_references.flat_map(&.authors).should_not contain("")
    end

    it "returns nil rather than raising for an unparseable id" do
      CWE.external_reference("").should be_nil
      CWE.external_reference("not a reference").should be_nil
    end
  end
end

describe "malformed external reference IDs" do
  it "treats an invalid UTF-8 lookup as a miss" do
    CWE.external_reference(String.new(Bytes[0xff])).should be_nil
  end
end

describe "CWE catalog stream encoding" do
  it "rejects invalid UTF-8 in string input even outside the indexed fields" do
    payload = %({"weaknesses":[],"extra":"\xff"})
    expect_raises(CWE::Error, /malformed CWE document.*UTF-8/) do
      CWE::Catalog.from_json(payload)
    end
    CWE::Catalog.from_json(%({"weaknesses":[],"catalog_name":"테스트"})).catalog_name.should eq("테스트")
  end

  it "wraps invalid UTF-8 while reading a JSON stream" do
    payload = %({"catalog_version":"#{String.new(Bytes[0xff])}"})
    expect_raises(CWE::Error, /malformed CWE document/) do
      CWE::Catalog.from_json(IO::Memory.new(payload))
    end
  end
end
