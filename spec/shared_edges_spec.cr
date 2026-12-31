require "./spec_helper"

describe CWE::Catalog do
  it "deduplicates direct and inverse edges while preserving view-specific breadth-first order" do
    root = CWE::Weakness.new(1, "A", related_weaknesses: [CWE::Related.new("ParentOf", 2, 1000)])
    child = CWE::Weakness.new(2, "B", related_weaknesses: [CWE::Related.new("ChildOf", 1, 1003)])
    leaf = CWE::Weakness.new(3, "C", related_weaknesses: [CWE::Related.new("ChildOf", 2, 1000), CWE::Related.new("ChildOf", 1, 1003)])
    catalog = CWE::Catalog.new("1", "", [leaf, child, root])
    catalog.parents_of(2).map(&.id).should eq([1])
    catalog.ancestors_of(3).map(&.id).should eq([2, 1])
    catalog.ancestors_of(3, 1003).map(&.id).should eq([1])
    catalog.descendants_of(1, 1000, 1).map(&.id).should eq([2])
    catalog.descendants_of(1, 1000).map(&.id).should eq([2, 3])
  end
end
