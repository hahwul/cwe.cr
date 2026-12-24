require "json"
require "./types"

module CWE
  # A single CWE entry.
  #
  # Instances are constructed once when the embedded catalog is loaded
  # (`CWE::Catalog`) and are then immutable. All accessors are pure reads
  # over the parsed data — no I/O happens after the initial load.
  #
  # ```
  # w = CWE.find!("CWE-79")
  # w.name                           # => "Improper Neutralization of Input During Web Page Generation"
  # w.abstraction                    # => CWE::Abstraction::Base
  # w.parent_relations.map(&.cwe_id) # => [74, 74]
  # ```
  class Weakness
    include Comparable(Weakness)

    getter id : Int32
    getter name : String
    getter abstraction : Abstraction
    getter structure : Structure
    getter status : Status
    getter description : String?
    getter extended_description : String?
    getter likelihood_of_exploit : String?
    # `<Technical_Nuance>`, added in CWE 5.0. Much of what earlier releases
    # kept in `extended_description` now lives here.
    getter technical_nuance : String?
    getter dimensions : Array(Dimension)
    getter diagram : String?

    @related_weaknesses : Array(Related)
    getter ordinalities : Array(Ordinality)
    getter applicable_platforms : Array(ApplicablePlatform)
    getter alternate_terms : Array(AlternateTerm)
    getter modes_of_introduction : Array(ModeOfIntroduction)
    getter common_consequences : Array(Consequence)
    getter detection_methods : Array(DetectionMethod)
    getter potential_mitigations : Array(Mitigation)
    getter observed_examples : Array(ObservedExample)
    getter demonstrative_examples : Array(DemonstrativeExample)
    getter taxonomy_mappings : Array(TaxonomyMapping)
    getter related_attack_patterns : Array(Int32)
    getter notes : Array(Note)
    getter background_details : Array(String)
    getter functional_areas : Array(String)
    getter affected_resources : Array(String)
    getter exploitation_factors : Array(String)
    getter references : Array(ReferenceLink)
    getter mapping_notes : MappingNotes?
    getter content_history : ContentHistory?

    # Raw fields kept for the catalog's internal use; not part of the public
    # surface but exposed for callers that want to introspect the underlying
    # representation.
    getter raw_abstraction : String?
    getter raw_status : String?
    getter raw_structure : String?

    def initialize(
      @id : Int32,
      @name : String,
      @abstraction : Abstraction = Abstraction::Other,
      @status : Status = Status::Other,
      @structure : Structure = Structure::Simple,
      @description : String? = nil,
      @extended_description : String? = nil,
      @likelihood_of_exploit : String? = nil,
      @related_weaknesses : Array(Related) = [] of Related,
      @ordinalities : Array(Ordinality) = [] of Ordinality,
      @applicable_platforms : Array(ApplicablePlatform) = [] of ApplicablePlatform,
      @alternate_terms : Array(AlternateTerm) = [] of AlternateTerm,
      @modes_of_introduction : Array(ModeOfIntroduction) = [] of ModeOfIntroduction,
      @common_consequences : Array(Consequence) = [] of Consequence,
      @detection_methods : Array(DetectionMethod) = [] of DetectionMethod,
      @potential_mitigations : Array(Mitigation) = [] of Mitigation,
      @observed_examples : Array(ObservedExample) = [] of ObservedExample,
      @demonstrative_examples : Array(DemonstrativeExample) = [] of DemonstrativeExample,
      @taxonomy_mappings : Array(TaxonomyMapping) = [] of TaxonomyMapping,
      @related_attack_patterns : Array(Int32) = [] of Int32,
      @notes : Array(Note) = [] of Note,
      @background_details : Array(String) = [] of String,
      @functional_areas : Array(String) = [] of String,
      @affected_resources : Array(String) = [] of String,
      @exploitation_factors : Array(String) = [] of String,
      @references : Array(ReferenceLink) = [] of ReferenceLink,
      @mapping_notes : MappingNotes? = nil,
      @content_history : ContentHistory? = nil,
      @raw_abstraction : String? = nil,
      @raw_status : String? = nil,
      @raw_structure : String? = nil,
      @technical_nuance : String? = nil,
      @dimensions : Array(Dimension) = [] of Dimension,
      @diagram : String? = nil,
    )
      @related_weaknesses = @related_weaknesses.dup
    end

    # Return a copy so callers cannot invalidate the catalog's relationship index.
    def related_weaknesses : Array(Related)
      @related_weaknesses.dup
    end

    # Canonical identifier with the `CWE-` prefix, e.g. `"CWE-79"`.
    def cwe_id : String
      "CWE-#{@id}"
    end

    # URL on cwe.mitre.org for this entry.
    def url : String
      "https://cwe.mitre.org/data/definitions/#{@id}.html"
    end

    # Subset of `related_weaknesses` with the given nature.
    def related_with(nature : String) : Array(Related)
      @related_weaknesses.select { |r| r.nature == nature }
    end

    # Visits matching edges in catalog order without copying the relation list.
    def each_related_with(nature : String, & : Related ->) : Nil
      @related_weaknesses.each { |r| yield r if r.nature == nature }
    end

    # Edges of the form `ChildOf` — i.e. the catalog parents of this entry.
    def parent_relations : Array(Related)
      related_with("ChildOf")
    end

    # Edges of the form `ParentOf` — children that point back at this entry.
    # MITRE expresses the relationship from the child's side, so as of CWE 5.0
    # this is empty for every entry; use `Catalog#children_of` for the answer.
    def child_relations : Array(Related)
      related_with("ParentOf")
    end

    def peer_relations : Array(Related)
      related_with("PeerOf")
    end

    # Chain edges: this weakness can precede / follow another in a chain.
    # As with `ParentOf`, MITRE records chains from one side only, so
    # `can_follow_relations` is empty across CWE 5.0 — the inverse of a
    # `CanPrecede` edge has to be found on the other entry.
    def can_precede_relations : Array(Related)
      related_with("CanPrecede")
    end

    def can_follow_relations : Array(Related)
      related_with("CanFollow")
    end

    # `CanAlsoBe` — the weakness may be described by another entry in some
    # circumstances.
    def can_also_be_relations : Array(Related)
      related_with("CanAlsoBe")
    end

    # `Requires` / `StartsWith` — the composite and chain members MITRE lists
    # on `Compound` entries (`Structure` of `Composite` / `Chain`).
    def requires_relations : Array(Related)
      related_with("Requires")
    end

    def starts_with_relations : Array(Related)
      related_with("StartsWith")
    end

    # `Overlaps` — added in CWE 5.0: the two entries cover partly the same
    # ground without one being a child of the other. As with `ParentOf`,
    # MITRE records each edge on one entry only (788 -> 126 / 787,
    # 1476 -> 1264), so the other side's list is empty.
    def overlaps_relations : Array(Related)
      related_with("Overlaps")
    end

    # OWASP entries in `taxonomy_mappings`.
    def owasp_mappings : Array(TaxonomyMapping)
      @taxonomy_mappings.select(&.taxonomy_name.starts_with?("OWASP"))
    end

    # CAPEC IDs this weakness is mapped to (Common Attack Pattern Enumeration).
    def capec_ids : Array(Int32)
      @related_attack_patterns
    end

    # True if the catalog marks this entry deprecated.
    def deprecated? : Bool
      @status == Status::Deprecated || @name.starts_with?("DEPRECATED:")
    end

    # CWE 4.x mapping policy. `MappingUsage::Other` is returned when the
    # entry has no `<Mapping_Notes>` block (older entries; categories that
    # predate the policy).
    def mapping_usage : MappingUsage
      @mapping_notes.try(&.usage) || MappingUsage::Other
    end

    # True when MITRE marks this entry as an acceptable mapping target
    # (`Allowed` or `Allowed-with-Review`).
    def mappable? : Bool
      case mapping_usage
      when .allowed?, .allowed_with_review? then true
      else                                       false
      end
    end

    def chain? : Bool
      @structure == Structure::Chain
    end

    def composite? : Bool
      @structure == Structure::Composite
    end

    # True for any Compound entry (Chain or Composite).
    def compound? : Bool
      chain? || composite?
    end

    # Single-line summary suitable for log lines / CLI output:
    # `"CWE-79: Improper Neutralization of Input ... (Base, Stable)"`.
    def summary : String
      String.build do |io|
        io << cwe_id << ": " << @name
        io << " (" << @abstraction
        io << ", " << @status
        io << ')'
      end
    end

    # Order by numeric id — useful for stable sort of result sets.
    def <=>(other : Weakness) : Int32
      @id <=> other.id
    end

    def ==(other : Weakness) : Bool
      @id == other.id
    end

    def hash(hasher)
      @id.hash(hasher)
    end

    def to_s(io : IO) : Nil
      io << cwe_id
    end

    def inspect(io : IO) : Nil
      io << "#<CWE::Weakness " << cwe_id << ' ' << @name.inspect << '>'
    end
  end
end
