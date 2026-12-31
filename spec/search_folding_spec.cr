require "./spec_helper"

describe CWE::Catalog do
  it "matches overlapping ASCII substrings, Unicode and long queries across fields" do
    long = "Word" * 12
    nodes = [
      CWE::Weakness.new(1, "AABa", description: "Example"),
      CWE::Weakness.new(2, "ÉLÉMENT", technical_nuance: "ABa"),
      CWE::Weakness.new(3, long, alternate_terms: [CWE::AlternateTerm.new("Sample", "éLément")]),
    ]
    catalog = CWE::Catalog.new("1", "today", nodes)
    catalog.search_by_name("  aba ").map(&.id).should eq([1])
    catalog.search("ABa").map(&.id).should eq([1, 2])
    catalog.search("ÉlÉment").map(&.id).should eq([2, 3])
    catalog.search_by_name(long.upcase).map(&.id).should eq([3])
    catalog.search("  ").should be_empty
  end
end
