require "./spec_helper"

describe CWE::Catalog do
  it "handles duplicate views before a branch and honors prioritized parent order" do
    nodes = [
      CWE::Weakness.new(1, "first", CWE::Abstraction::Pillar),
      CWE::Weakness.new(2, "second", CWE::Abstraction::Pillar),
      CWE::Weakness.new(3, "branch", related_weaknesses: [CWE::Related.new("ChildOf", 1, 700), CWE::Related.new("ChildOf", 2, 1000)]),
      CWE::Weakness.new(4, "leaf", related_weaknesses: [CWE::Related.new("ChildOf", 3, 1000), CWE::Related.new("ChildOf", 3, 1003)]),
    ]
    CWE::Catalog.new("v", "today", nodes).pillar_of(4).try(&.id).should eq(2)
  end

  it "retains the depth guard and stops at a dangling edge" do
    nodes = Array.new(36) do |i|
      CWE::Weakness.new(i + 1, "node", related_weaknesses: [CWE::Related.new("ChildOf", i + 2, 1000)])
    end
    catalog = CWE::Catalog.new("v", "today", nodes)
    catalog.pillar_of(1).try(&.id).should eq(33)
    catalog.pillar_of(35).try(&.id).should eq(36)
    catalog.pillar_of(36).should be_nil
  end
end

describe CWE::Catalog do
  it "uses the last distinct ancestor when a chain enters a cycle" do
    nodes = [2, 3, 4, 2].map_with_index do |parent, i|
      CWE::Weakness.new(i + 1, "node", related_weaknesses: [CWE::Related.new("ChildOf", parent, 1000)])
    end
    catalog = CWE::Catalog.new("v", "today", nodes)
    catalog.pillar_of(1).try(&.id).should eq(4)
    catalog.pillar_of(2).try(&.id).should eq(4)
  end
end
