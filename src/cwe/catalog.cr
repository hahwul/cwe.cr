require "json"
require "./types"
require "./weakness"
require "./category"
require "./error"

module CWE
  # The in-memory CWE catalog.
  #
  # The default instance (`CWE::Catalog.default`) is built once from the JSON
  # blob embedded at compile time and cached for the life of the process.
  # All `CWE.find`, `CWE.search`, etc. helpers route through this default
  # catalog.
  #
  # Constructing your own `Catalog` (e.g. from a different JSON file or a
  # filtered subset) is supported but rarely necessary — the embedded blob
  # is built from MITRE's full XML catalog, deprecated entries included.
  class Catalog
    # Embedded source data. Loaded at compile time so the resulting binary
    # is self-contained — no I/O is required to look up any CWE entry.
    EMBEDDED_JSON = {{ read_file("#{__DIR__}/data/weaknesses.json") }}

    # Atomic so the lock-free fast path below has acquire/release ordering: a
    # plain class var let another thread (on a weakly ordered CPU such as
    # ARM64) see the pointer before the catalog's own fields were visible.
    @@default = Atomic(Catalog?).new(nil)
    @@default_mutex = Mutex.new

    # The catalog backed by the embedded MITRE data. Built on first access;
    # subsequent calls return the cached instance. Thread-safe — concurrent
    # first calls won't race on the lazy parse.
    def self.default : Catalog
      if existing = @@default.get(:acquire)
        return existing
      end
      @@default_mutex.synchronize do
        if existing = @@default.get(:acquire)
          existing
        else
          catalog = from_json(EMBEDDED_JSON)
          @@default.set(catalog, :release)
          catalog
        end
      end
    end

    # The MITRE catalog version string, e.g. `"5.0"`, or `"unknown"` if the
    # source document did not carry one.
    getter catalog_version : String
    getter catalog_name : String?
    getter catalog_date : String?
    # ISO-8601 UTC timestamp at which the embedded blob was generated.
    getter generated_at : String

    @by_id : Hash(Int32, Weakness)
    @sorted : Array(Weakness)
    @categories_by_id : Hash(Int32, Category)
    @sorted_categories : Array(Category)
    @views_by_id : Hash(Int32, View)
    @sorted_views : Array(View)
    # Inverted index: for each weakness id, the set of weaknesses that point
    # at it via a `ChildOf` edge. Built once at construction so `children_of`
    # is O(children) instead of O(catalog).
    @children_index : Hash(Int32, Array(Weakness))
    @inverse_parents : Hash(Int32, Array(Related))
    @inverse_members : Hash(Int32, Array(Int32))
    @external_refs_by_id : Hash(String, ExternalReference)
    @external_ref_aliases : Hash(String, ExternalReference?)
    @sorted_external_refs : Array(ExternalReference)

    def initialize(@catalog_version : String, @generated_at : String,
                   weaknesses : Array(Weakness),
                   categories : Array(Category) = [] of Category,
                   views : Array(View) = [] of View,
                   external_references : Array(ExternalReference) = [] of ExternalReference,
                   @catalog_name = nil, @catalog_date = nil, *, reject_duplicates : Bool = false)
      # Each sorted list is derived from its id map rather than from the
      # input array, so a document that repeats an id cannot leave the two
      # disagreeing: `size`/`all`/`each` and `find` always see the same set,
      # and the children index below is built only from reachable entries.
      # On a duplicate the last occurrence wins unless rejection was requested.
      @by_id = Hash(Int32, Weakness).new(initial_capacity: weaknesses.size)
      weaknesses.each do |w|
        id = w.id
        if reject_duplicates && @by_id.has_key?(id)
          raise CWE::Error.new("duplicate weakness ID #{id.inspect}")
        end
        @by_id[id] = w
      end
      @sorted = @by_id.values.sort!

      @categories_by_id = Hash(Int32, Category).new(initial_capacity: categories.size)
      categories.each do |c|
        id = c.id
        if reject_duplicates && @categories_by_id.has_key?(id)
          raise CWE::Error.new("duplicate category ID #{id.inspect}")
        end
        @categories_by_id[id] = c
      end
      @sorted_categories = @categories_by_id.values.sort!

      @views_by_id = Hash(Int32, View).new(initial_capacity: views.size)
      views.each do |v|
        id = v.id
        if reject_duplicates && @views_by_id.has_key?(id)
          raise CWE::Error.new("duplicate view ID #{id.inspect}")
        end
        @views_by_id[id] = v
      end
      @sorted_views = @views_by_id.values.sort!

      @external_refs_by_id = {} of String => ExternalReference
      external_references.each do |r|
        id = r.reference_id.strip
        if reject_duplicates && @external_refs_by_id.has_key?(id)
          raise CWE::Error.new("duplicate external reference ID #{id.inspect}")
        end
        @external_refs_by_id[id] = r
      end
      @external_ref_aliases = {} of String => ExternalReference?
      @external_refs_by_id.each do |id, ref|
        alias_id = canonical_ref_id(id)
        @external_ref_aliases[alias_id] = @external_ref_aliases.has_key?(alias_id) ? nil : ref
      end
      @sorted_external_refs = @external_refs_by_id.values.sort_by! { |r| ref_sort_key(r.reference_id) }

      @inverse_members = Hash(Int32, Array(Int32)).new { |h, k| h[k] = [] of Int32 }
      @sorted_categories.each { |c| c.member_of.each { |r| @inverse_members[r.cwe_id] << c.id } }
      @sorted_views.each { |v| v.member_of.each { |r| @inverse_members[r.cwe_id] << v.id } }

      @inverse_parents = Hash(Int32, Array(Related)).new { |h, k| h[k] = [] of Related }
      @sorted.each do |parent|
        parent.each_related_with("ParentOf") do |r|
          @inverse_parents[r.cwe_id] << Related.new("ChildOf", parent.id, r.view_id, r.ordinal)
        end
      end

      @children_index = Hash(Int32, Array(Weakness)).new { |h, k| h[k] = [] of Weakness }
      @sorted.each do |w|
        each_parent_relation(w) do |r|
          # All edges for this child are visited together, even across views.
          bucket = @children_index[r.cwe_id]
          bucket << w unless bucket.last?.try(&.id) == w.id
        end
      end
    end

    # MITRE places the `Pillar` tier only in the Research view. Edges declared
    # by any other view (7PK, Simplified Mapping, CISQ, Hardware Design) belong
    # to a different hierarchy, so `pillar_of` follows them only as a last
    # resort.
    RESEARCH_VIEW_ID = 1000

    # Build a `Catalog` from a JSON document with the schema produced by
    # `data/build_data.cr`. Useful for testing and for callers that ship
    # their own subset.
    #
    # A document that is not valid JSON raises `CWE::Error` (with the parser's
    # message and the `JSON::ParseException` as its cause) rather than letting
    # the parse error escape — every other failure mode here is already a
    # `CWE::Error`, and callers should only need to rescue the one type.
    # Pass max_bytes to bound the raw document before JSON decoding.
    # A limited IO is read up to one byte past the cap and stays open.
    # max_entries bounds the combined top-level record count after JSON
    # decoding and before building typed records and indexes.
    # Set reject_duplicates to reject repeated IDs within each collection
    # instead of replacing earlier entries. Reference IDs are trimmed first.
    def self.from_json(input : String | IO, *, max_bytes : Int32? = nil, max_entries : Int32? = nil, reject_duplicates : Bool = false) : Catalog
      raise ArgumentError.new("max_entries must be non-negative") if max_entries && max_entries < 0
      if max_bytes
        raise ArgumentError.new("max_bytes must be non-negative") if max_bytes < 0
        if input.is_a?(IO)
          raw = IO::Sized.new(input, max_bytes).gets_to_end
          if raw.bytesize == max_bytes && input.read_byte
            raise CWE::Error.new("CWE document exceeds #{max_bytes} bytes")
          end
          input = raw
        elsif input.bytesize > max_bytes
          raise CWE::Error.new("CWE document exceeds #{max_bytes} bytes")
        end
      end

      # The IO lexer decodes bytes as it reads. The String lexer can pass
      # invalid bytes through, including in keys or fields we never index.
      if input.is_a?(String) && !input.valid_encoding?
        raise CWE::Error.new("malformed CWE document: invalid UTF-8")
      end
      doc = begin
        ::JSON.parse(input)
      rescue ex : ::JSON::ParseException | InvalidByteSequenceError
        raise CWE::Error.new("malformed CWE document: #{ex.message}", cause: ex)
      end
      unless doc.as_h?
        raise CWE::Error.new("malformed CWE document: top level must be an object")
      end

      version = raw_s(doc, "catalog_version") || "unknown"
      generated = raw_s(doc, "generated_at") || ""

      unless field(doc, "weaknesses")
        raise CWE::Error.new("malformed CWE document: missing required \"weaknesses\" key")
      end
      weaknesses = entry_array(doc, "weaknesses")
      categories = entry_array(doc, "categories")
      views = entry_array(doc, "views")
      external_references = entry_array(doc, "external_references")
      if max_entries && weaknesses.size.to_i64 + categories.size + views.size + external_references.size > max_entries
        raise CWE::Error.new("CWE catalog exceeds #{max_entries} entries")
      end
      ws = weaknesses.map { |w| weakness_from_json(w) }
      cats = categories.map { |c| category_from_json(c) }
      vws = views.map { |v| view_from_json(v) }
      ers = external_references.map { |r| external_reference_from_json(r) }
      new(version, generated, ws, cats, vws, ers,
        catalog_name: s(doc, "catalog_name"), catalog_date: s(doc, "catalog_date"), reject_duplicates: reject_duplicates)
    end

    # Defensive JSON access
    #
    # `from_json` is public API, so it has to cope with any document a caller
    # hands it — not just the one `data/build_data.cr` produces. The helpers
    # below degrade a structurally wrong node (a scalar where an object was
    # expected, a string where an array was expected) to nil / an empty list
    # instead of letting `JSON::Any`'s raw `TypeCastError` — or its bare
    # `Exception: Expected Hash for #[]?` — escape. Required fields still
    # raise a wrapped `CWE::Error`.

    # Value at `key`, or nil when `j` is not an object or has no such key.
    private def self.field(j : ::JSON::Any, key : String) : ::JSON::Any?
      j.as_h?.try(&.[key]?)
    end

    # String at `key`, verbatim; nil when absent or not a string.
    private def self.raw_s(j : ::JSON::Any, key : String) : String?
      field(j, key).try(&.as_s?)
    end

    # As `raw_s`, but an empty string reads as "absent".
    private def self.s(j : ::JSON::Any, key : String) : String?
      str = raw_s(j, key)
      str && !str.empty? ? str : nil
    end

    # Int32 at `key`; nil when absent, non-numeric, or out of Int32 range.
    private def self.i32(j : ::JSON::Any, key : String) : Int32?
      n = field(j, key).try(&.as_i64?) || return
      n.to_i32 if Int32::MIN <= n && n <= Int32::MAX
    end

    # Top-level entry list. Absent reads as empty; present-but-not-an-array
    # is a malformed document.
    private def self.entry_array(doc : ::JSON::Any, key : String) : Array(::JSON::Any)
      node = field(doc, key) || return [] of ::JSON::Any
      node.as_a? || raise CWE::Error.new(
        "malformed CWE document: #{key.inspect} must be an array")
    end

    # Object elements of the array at `key`; non-object elements are skipped,
    # an absent or non-array node yields an empty list.
    private def self.objects(j : ::JSON::Any, key : String) : Array(::JSON::Any)
      node = field(j, key) || return [] of ::JSON::Any
      arr = node.as_a? || return [] of ::JSON::Any
      arr.select { |e| !e.as_h?.nil? }
    end

    # Non-empty string elements of the array at `key`; other elements are
    # skipped, so an empty string reads as absent, as it does in `s`.
    private def self.strings(j : ::JSON::Any, key : String) : Array(String)
      node = field(j, key) || return [] of String
      arr = node.as_a? || return [] of String
      arr.compact_map(&.as_s?.presence)
    end

    # Int32 elements of the array at `key`; other elements are skipped.
    private def self.int32s(j : ::JSON::Any, key : String) : Array(Int32)
      node = field(j, key) || return [] of Int32
      arr = node.as_a? || return [] of Int32
      arr.compact_map do |e|
        n = e.as_i64?
        n.to_i32 if n && Int32::MIN <= n && n <= Int32::MAX
      end
    end

    # The object at `key`, or nil when absent or not an object.
    private def self.object(j : ::JSON::Any, key : String) : ::JSON::Any?
      node = field(j, key) || return
      node.as_h? ? node : nil
    end

    private def self.external_reference_from_json(j : ::JSON::Any) : ExternalReference
      ExternalReference.new(
        reference_id: (raw_s(j, "reference_id") ||
                       raise CWE::Error.new("external reference missing reference_id")),
        authors: strings(j, "authors"),
        title: s(j, "title"),
        edition: s(j, "edition"),
        publication: s(j, "publication"),
        publication_year: s(j, "publication_year"),
        publication_month: s(j, "publication_month"),
        publication_day: s(j, "publication_day"),
        publisher: s(j, "publisher"),
        url: s(j, "url"),
        url_date: s(j, "url_date"),
        alt_url: s(j, "alt_url"),
        alt_url_date: s(j, "alt_url_date"),
        media_types: strings(j, "media_types"),
        access_restrictions: s(j, "access_restrictions"),
        rationales: strings(j, "rationales"),
      )
    end

    private def self.category_from_json(j : ::JSON::Any) : Category
      raise CWE::Error.new("malformed CWE document: each category must be an object") unless j.as_h?
      id = i32(j, "id") || raise CWE::Error.new("category missing id")
      status_raw = raw_s(j, "status")
      Category.new(
        id: id,
        name: raw_s(j, "name") || "",
        status: Status.parse_label(status_raw),
        summary: s(j, "summary"),
        members: parse_members(j, "members"),
        member_of: parse_members(j, "member_of"),
        notes: objects(j, "notes").map { |x| parse_note(x) },
        taxonomy_mappings: objects(j, "taxonomy_mappings").map { |x| parse_taxonomy(x) },
        references: objects(j, "references").compact_map { |x| parse_reference_link(x) },
        mapping_notes: object(j, "mapping_notes").try { |x| parse_mapping_notes(x) },
        content_history: object(j, "content_history").try { |x| parse_content_history(x) },
        raw_status: status_raw,
      )
    end

    private def self.view_from_json(j : ::JSON::Any) : View
      raise CWE::Error.new("malformed CWE document: each view must be an object") unless j.as_h?
      id = i32(j, "id") || raise CWE::Error.new("view missing id")
      status_raw = raw_s(j, "status")
      View.new(
        id: id,
        name: raw_s(j, "name") || "",
        type: s(j, "type"),
        status: Status.parse_label(status_raw),
        objective: s(j, "objective"),
        filter: s(j, "filter"),
        implicit_member_ids: int32s(j, "implicit_member_ids"),
        members: parse_members(j, "members"),
        member_of: parse_members(j, "member_of"),
        audience: objects(j, "audience").map { |x| parse_stakeholder(x) },
        notes: objects(j, "notes").map { |x| parse_note(x) },
        references: objects(j, "references").compact_map { |x| parse_reference_link(x) },
        mapping_notes: object(j, "mapping_notes").try { |x| parse_mapping_notes(x) },
        content_history: object(j, "content_history").try { |x| parse_content_history(x) },
        raw_status: status_raw,
      )
    end

    private def self.parse_reference_link(x : ::JSON::Any) : ReferenceLink?
      id = s(x, "external_reference_id") || return
      ReferenceLink.new(
        external_reference_id: id,
        section: s(x, "section"),
      )
    end

    private def self.parse_stakeholder(x : ::JSON::Any) : Stakeholder
      Stakeholder.new(
        type: raw_s(x, "type") || "",
        description: s(x, "description"),
      )
    end

    private def self.parse_mapping_notes(j : ::JSON::Any) : MappingNotes
      raw_usage = raw_s(j, "usage")
      MappingNotes.new(
        usage: MappingUsage.parse_label(raw_usage),
        raw_usage: raw_usage,
        rationale: s(j, "rationale"),
        comments: s(j, "comments"),
        reasons: strings(j, "reasons"),
        suggestions: objects(j, "suggestions").compact_map { |x| parse_mapping_suggestion(x) },
      )
    end

    private def self.parse_mapping_suggestion(x : ::JSON::Any) : MappingSuggestion?
      id = i32(x, "cwe_id") || return
      MappingSuggestion.new(
        cwe_id: id,
        comment: s(x, "comment"),
      )
    end

    private def self.parse_content_history(j : ::JSON::Any) : ContentHistory
      ContentHistory.new(
        submission_date: s(j, "submission_date"),
        submission_name: s(j, "submission_name"),
        submission_organization: s(j, "submission_organization"),
        last_modification_date: s(j, "last_modification_date"),
        modification_count: i32(j, "modification_count") || 0,
        submissions: objects(j, "submissions").map { |x| parse_submission(x) },
        contributions: objects(j, "contributions").map { |x| parse_contribution(x) },
        modifications: objects(j, "modifications").map { |x| parse_modification(x) },
        previous_entry_names: objects(j, "previous_entry_names").compact_map do |x|
          if name = s(x, "name")
            PreviousEntryName.new(name, s(x, "date"), s(x, "version"))
          end
        end,
      )
    end

    private def self.parse_submission(j : ::JSON::Any) : Submission
      Submission.new(
        name: s(j, "name"), names: strings(j, "names"), organization: s(j, "organization"),
        date: s(j, "date"), comment: s(j, "comment"), version: s(j, "version"),
        release_date: s(j, "release_date"),
      )
    end

    private def self.parse_contribution(j : ::JSON::Any) : Contribution
      Contribution.new(
        type: s(j, "type"), names: strings(j, "names"), organization: s(j, "organization"),
        date: s(j, "date"), comment: s(j, "comment"), version: s(j, "version"),
        release_date: s(j, "release_date"),
      )
    end

    private def self.parse_modification(j : ::JSON::Any) : Modification
      Modification.new(
        name: s(j, "name"), organization: s(j, "organization"), date: s(j, "date"),
        comment: s(j, "comment"), version: s(j, "version"), release_date: s(j, "release_date"),
        importance: s(j, "importance"),
      )
    end

    private def self.parse_demonstrative_example(j : ::JSON::Any) : DemonstrativeExample
      DemonstrativeExample.new(
        intro_text: s(j, "intro_text"),
        body_text: strings(j, "body_text"),
        example_code: objects(j, "example_code").map { |c| parse_example_code(c) },
        reference_ids: strings(j, "reference_ids"),
        example_id: s(j, "example_id"),
        title_text: s(j, "title_text"),
        references: objects(j, "references").compact_map { |x| parse_reference_link(x) },
        entries: parse_example_entries(j),
      )
    end

    private def self.parse_example_entries(j : ::JSON::Any) : Array(String | ExampleCode)
      rows = field(j, "entries").try(&.as_a?) || return [] of String | ExampleCode
      rows.compact_map do |row|
        if row.as_h?
          parse_example_code(row) if s(row, "code")
        else
          row.as_s?.presence
        end
      end
    end

    private def self.parse_example_code(j : ::JSON::Any) : ExampleCode
      ExampleCode.new(
        code: raw_s(j, "code") || "",
        nature: s(j, "nature"),
        language: s(j, "language"),
      )
    end

    private def self.parse_members(j : ::JSON::Any, key : String) : Array(Category::Member)
      objects(j, key).compact_map do |m|
        id = i32(m, "cwe_id") || next
        Category::Member.new(
          cwe_id: id,
          view_id: i32(m, "view_id") || 0,
          dimensions: parse_dimensions(m),
          note: s(m, "note"),
        )
      end
    end

    private def self.weakness_from_json(j : ::JSON::Any) : Weakness
      raise CWE::Error.new("malformed CWE document: each weakness must be an object") unless j.as_h?
      id = i32(j, "id") || raise CWE::Error.new("weakness missing id")
      name = raw_s(j, "name") || ""
      abs_raw = raw_s(j, "abstraction")
      status_raw = raw_s(j, "status")
      structure_raw = raw_s(j, "structure")

      Weakness.new(
        id: id,
        name: name,
        abstraction: Abstraction.parse_label(abs_raw),
        status: Status.parse_label(status_raw),
        structure: Structure.parse_label(structure_raw),
        description: raw_s(j, "description"),
        extended_description: raw_s(j, "extended_description"),
        technical_nuance: raw_s(j, "technical_nuance"),
        dimensions: parse_dimensions(j),
        diagram: s(j, "diagram"),
        likelihood_of_exploit: raw_s(j, "likelihood_of_exploit"),
        related_weaknesses: objects(j, "related_weaknesses").compact_map { |x| parse_related(x) },
        ordinalities: objects(j, "ordinalities").map { |x| parse_ordinality(x) },
        applicable_platforms: objects(j, "applicable_platforms").compact_map { |x| parse_platform(x) },
        alternate_terms: objects(j, "alternate_terms").map { |x| parse_alt_term(x) },
        modes_of_introduction: objects(j, "modes_of_introduction").map { |x| parse_intro(x) },
        common_consequences: objects(j, "common_consequences").map { |x| parse_consequence(x) },
        detection_methods: objects(j, "detection_methods").map { |x| parse_detection(x) },
        potential_mitigations: objects(j, "potential_mitigations").map { |x| parse_mitigation(x) },
        observed_examples: objects(j, "observed_examples").map { |x| parse_example(x) },
        demonstrative_examples: objects(j, "demonstrative_examples").map { |x| parse_demonstrative_example(x) },
        taxonomy_mappings: objects(j, "taxonomy_mappings").map { |x| parse_taxonomy(x) },
        related_attack_patterns: int32s(j, "related_attack_patterns"),
        notes: objects(j, "notes").map { |x| parse_note(x) },
        background_details: strings(j, "background_details"),
        functional_areas: strings(j, "functional_areas"),
        affected_resources: strings(j, "affected_resources"),
        exploitation_factors: strings(j, "exploitation_factors"),
        references: objects(j, "references").compact_map { |x| parse_reference_link(x) },
        mapping_notes: object(j, "mapping_notes").try { |x| parse_mapping_notes(x) },
        content_history: object(j, "content_history").try { |x| parse_content_history(x) },
        raw_abstraction: abs_raw,
        raw_status: status_raw,
        raw_structure: structure_raw,
      )
    end

    private def self.parse_related(x : ::JSON::Any) : Related?
      id = i32(x, "cwe_id") || return
      nature = s(x, "nature") || return
      Related.new(
        nature: nature,
        cwe_id: id,
        view_id: i32(x, "view_id") || 0,
        ordinal: s(x, "ordinal"),
        chain_id: s(x, "chain_id"),
        dimensions: parse_dimensions(x),
        note: s(x, "note"),
      )
    end

    private def self.parse_dimensions(j : ::JSON::Any) : Array(Dimension)
      objects(j, "dimensions").compact_map do |x|
        type = s(x, "type") || next
        value = s(x, "value") || next
        Dimension.new(type, value)
      end
    end

    private def self.parse_custom_phases(j : ::JSON::Any) : Array(CustomPhase)
      objects(j, "custom_phases").compact_map { |row| parse_custom_phase(row) }
    end

    private def self.parse_custom_phase(row : ::JSON::Any) : CustomPhase?
      domain = s(row, "domain") || return
      value = s(row, "value") || return
      CustomPhase.new(domain, value)
    end

    private def self.parse_phase_entries(j : ::JSON::Any) : Array(PhaseEntry)
      rows = field(j, "phase_entries").try(&.as_a?) || return [] of PhaseEntry
      rows.compact_map do |row|
        row.as_s?.presence || parse_custom_phase(row)
      end
    end

    private def self.parse_ordinality(x : ::JSON::Any) : Ordinality
      Ordinality.new(
        ordinality: raw_s(x, "ordinality") || "",
        description: s(x, "description"),
      )
    end

    private def self.parse_platform(x : ::JSON::Any) : ApplicablePlatform?
      hash = x.as_h? || return
      keys = hash.keys
      kind, prefix = if keys.any?(&.starts_with?("language"))
                       {"Language", "language"}
                     elsif keys.any?(&.starts_with?("technology"))
                       {"Technology", "technology"}
                     elsif keys.any?(&.starts_with?("operating_system"))
                       {"OperatingSystem", "operating_system"}
                     elsif keys.any?(&.starts_with?("architecture"))
                       {"Architecture", "architecture"}
                     elsif keys.any?(&.starts_with?("paradigm"))
                       {"Paradigm", "paradigm"}
                     else
                       {"Unknown", "unknown"}
                     end
      ApplicablePlatform.new(
        kind: kind,
        name: s(x, "#{prefix}_name"),
        class_label: s(x, "#{prefix}_class"),
        prevalence: s(x, "#{prefix}_prevalence"),
        version: s(x, "#{prefix}_version"),
        note: s(x, "note"),
        cpe_id: s(x, "#{prefix}_cpe_id"),
      )
    end

    private def self.parse_alt_term(x : ::JSON::Any) : AlternateTerm
      AlternateTerm.new(
        term: raw_s(x, "term") || "",
        description: s(x, "description"),
        roles: strings(x, "roles"),
      )
    end

    # `phases` arrays, or the single `phase` of a document written before
    # entries kept more than one.
    private def self.parse_intro(x : ::JSON::Any) : ModeOfIntroduction
      ModeOfIntroduction.new(
        phase: raw_s(x, "phase") || "",
        note: s(x, "note"),
        phases: strings(x, "phases"),
        custom_phases: parse_custom_phases(x),
        phase_entries: parse_phase_entries(x),
      )
    end

    # `scopes` / `impacts` arrays, or the single `scope` / `impact` of a
    # document written before consequences kept more than one.
    private def self.parse_consequence(x : ::JSON::Any) : Consequence
      scopes = strings(x, "scopes")
      impacts = strings(x, "impacts")
      Consequence.new(
        scope: scopes.first? || raw_s(x, "scope") || "",
        impact: impacts.first? || s(x, "impact"),
        likelihood: s(x, "likelihood"),
        note: s(x, "note"),
        scopes: scopes,
        impacts: impacts,
        consequence_id: s(x, "consequence_id"),
      )
    end

    private def self.parse_detection(x : ::JSON::Any) : DetectionMethod
      DetectionMethod.new(
        method: raw_s(x, "method") || "",
        method_id: s(x, "method_id"),
        description: s(x, "description"),
        effectiveness: s(x, "effectiveness"),
        effectiveness_notes: s(x, "effectiveness_notes"),
        phases: strings(x, "phases"),
        custom_phases: parse_custom_phases(x),
        phase_entries: parse_phase_entries(x),
      )
    end

    private def self.parse_mitigation(x : ::JSON::Any) : Mitigation
      Mitigation.new(
        mitigation_id: s(x, "mitigation_id"),
        phase: s(x, "phase"),
        phases: strings(x, "phases"),
        custom_phases: parse_custom_phases(x),
        phase_entries: parse_phase_entries(x),
        strategy: s(x, "strategy"),
        description: s(x, "description"),
        effectiveness: s(x, "effectiveness"),
        effectiveness_notes: s(x, "effectiveness_notes"),
      )
    end

    private def self.parse_example(x : ::JSON::Any) : ObservedExample
      ObservedExample.new(
        reference: raw_s(x, "reference") || "",
        description: s(x, "description"),
        link: s(x, "link"),
        rationales: strings(x, "rationales"),
      )
    end

    private def self.parse_taxonomy(x : ::JSON::Any) : TaxonomyMapping
      TaxonomyMapping.new(
        taxonomy_name: raw_s(x, "taxonomy_name") || "",
        entry_id: s(x, "entry_id"),
        entry_name: s(x, "entry_name"),
        mapping_fit: s(x, "mapping_fit"),
      )
    end

    private def self.parse_note(x : ::JSON::Any) : Note
      Note.new(
        type: s(x, "type"),
        note: s(x, "note"),
        version: s(x, "version"),
        release_date: s(x, "release_date"),
      )
    end

    # Lookup

    # Narrow an arbitrary `Int` to the `Int32` the catalog is keyed by.
    # Ids outside the `Int32` range (an `Int64` parsed from user input, say)
    # simply cannot be in the catalog, so they yield nil here instead of
    # raising `OverflowError` from `to_i32` — lookups keep their documented
    # "returns nil / empty on a miss" contract for every `Int` input.
    private def narrow_id(id : Int) : Int32?
      id.to_i32 if Int32::MIN <= id && id <= Int32::MAX
    end

    # Number of entries in the catalog.
    def size : Int32
      @sorted.size
    end

    # All weaknesses, sorted by numeric id.
    #
    # Returns a fresh array on each call — the catalog's own storage is never
    # handed out, so a caller is free to sort/reject/clear the result without
    # corrupting the catalog. Use `each` to iterate without the copy.
    def all : Array(Weakness)
      @sorted.dup
    end

    # Iterate over all entries in numeric-id order.
    def each(& : Weakness ->) : Nil
      @sorted.each { |w| yield w }
    end

    # Find by integer id. Returns nil if not found.
    def find(id : Int) : Weakness?
      if i = narrow_id(id)
        @by_id[i]?
      end
    end

    # Find by `"CWE-79"` / `"cwe-79"` / `"79"`. Returns nil if the string
    # does not parse as a CWE id or the id is not in the catalog.
    def find(id : String) : Weakness?
      if i = CWE.parse_id?(id)
        @by_id[i]?
      end
    end

    # Bang variants — raise `NotFoundError` on miss.
    def find!(id : Int) : Weakness
      find(id) || raise NotFoundError.new("CWE-#{id} not in catalog")
    end

    def find!(id : String) : Weakness
      i = CWE.parse_id(id) # raises ParseError on bad input
      @by_id[i]? || raise NotFoundError.new("#{id} not in catalog")
    end

    # `Catalog[X]` syntax — same as `find!`.
    def [](id : Int) : Weakness
      find!(id)
    end

    def [](id : String) : Weakness
      find!(id)
    end

    # `Catalog[X]?` syntax — same as `find`.
    def []?(id : Int) : Weakness?
      find(id)
    end

    def []?(id : String) : Weakness?
      find(id)
    end

    def includes?(id : Int) : Bool
      if i = narrow_id(id)
        @by_id.has_key?(i)
      else
        false
      end
    end

    def includes?(id : String) : Bool
      if i = CWE.parse_id?(id)
        @by_id.has_key?(i)
      else
        false
      end
    end

    # Categories

    # Number of categories in the catalog (MITRE's `<Grouping>`s since CWE 5.0).
    def category_count : Int32
      @sorted_categories.size
    end

    # All categories, sorted by numeric id. Fresh array on each call, as `all`.
    def all_categories : Array(Category)
      @sorted_categories.dup
    end

    def category(id : Int) : Category?
      if i = narrow_id(id)
        @categories_by_id[i]?
      end
    end

    def category(id : String) : Category?
      if i = CWE.parse_id?(id)
        @categories_by_id[i]?
      end
    end

    def category!(id : Int) : Category
      category(id) || raise NotFoundError.new("CWE-#{id} is not a Category in this catalog")
    end

    def category!(id : String) : Category
      i = CWE.parse_id(id)
      @categories_by_id[i]? || raise NotFoundError.new("#{id} is not a Category in this catalog")
    end

    # Views

    def view_count : Int32
      @sorted_views.size
    end

    # All views, sorted by numeric id. Fresh array on each call, as `all`.
    def all_views : Array(View)
      @sorted_views.dup
    end

    def view(id : Int) : View?
      if i = narrow_id(id)
        @views_by_id[i]?
      end
    end

    def view(id : String) : View?
      if i = CWE.parse_id?(id)
        @views_by_id[i]?
      end
    end

    def view!(id : Int) : View
      view(id) || raise NotFoundError.new("CWE-#{id} is not a View in this catalog")
    end

    def view!(id : String) : View
      i = CWE.parse_id(id)
      @views_by_id[i]? || raise NotFoundError.new("#{id} is not a View in this catalog")
    end

    # External references

    # MITRE cites everything as `REF-<n>`, but the published XML carries at
    # least one typo: a citation whose `Reference_ID` is bare `"1300"`, with
    # no `REF-1300` anywhere else in the registry. Canonicalising both the
    # stored key and the query means the `REF-1300` form still resolves to
    # it, and gives the registry a stable numeric order.
    private def canonical_ref_id(id : String) : String
      s = id.strip
      return s unless s.valid_encoding?

      if md = /\A(?:[Rr][Ee][Ff][-_: ]?)?(\d+)\z/.match(s)
        "REF-#{md[1]}"
      else
        s
      end
    end

    # Sorts `REF-2` before `REF-10` (plain string order does the reverse) and
    # parks anything that isn't a numbered citation at the end.
    private def ref_sort_key(id : String) : {Int32, String}
      canonical = canonical_ref_id(id)
      if canonical.valid_encoding? && (md = /\AREF-(\d+)\z/.match(canonical)) && (n = md[1].to_i?)
        {n, id}
      else
        {Int32::MAX, id}
      end
    end

    # All catalog-level external references (citations), in `Reference_ID`
    # order (`REF-1`, `REF-2`, … `REF-10`, …).
    def external_references : Array(ExternalReference)
      @sorted_external_refs.dup
    end

    # Resolve a `Reference_ID` such as `"REF-2"` to its full citation.
    # Exact IDs take precedence. Bracketed IDs and case-insensitive numeric aliases
    # also resolve when they identify one citation.
    def external_reference(id : String) : ExternalReference?
      id = id.strip
      if ref = @external_refs_by_id[id]?
        return ref
      end
      if id.starts_with?('[') && id.ends_with?(']')
        id = id[1...-1].strip
      end
      @external_refs_by_id[id]? || @external_ref_aliases[canonical_ref_id(id)]?
    end

    def external_reference!(id : String) : ExternalReference
      external_reference(id) || raise NotFoundError.new("external reference #{id} not in catalog")
    end

    # Number of catalog-level external references.
    def external_reference_count : Int32
      @sorted_external_refs.size
    end

    # Unified entry lookup

    # Look up any entry by id — returns a `Weakness`, `Category`, or `View`
    # (in that order of preference). Useful when you don't know up front
    # which kind of CWE entity a given id refers to.
    def entry(id : Int) : Weakness | Category | View?
      find(id) || category(id) || view(id)
    end

    def entry(id : String) : Weakness | Category | View?
      find(id) || category(id) || view(id)
    end

    # Direct members of a Category or View, including implicit filters and
    # memberships declared from the member side. Most Graph views (699,
    # 700, 1400, the OWASP / CERT / SFP views, ...) are made of Categories
    # rather than Weaknesses, so this is their real top level. Ids not in
    # the catalog are skipped; `Category#members` / `View#members` keep the
    # raw edges.
    def member_entries_of(id : Int) : Array(Weakness | Category | View)
      member_ids_of(id).compact_map { |m| entry(m) }
    end

    def member_entries_of(id : String) : Array(Weakness | Category | View)
      i = CWE.parse_id?(id) || return [] of Weakness | Category | View
      member_entries_of(i)
    end

    # The Weaknesses among the direct members of a Category or View. Views
    # built from Categories (699, 700, 1400, ...) have none, so this is `[]`
    # for them; pass `resolve_categories: true` to also collect the
    # Weaknesses of member Categories (and of Categories nested in those),
    # direct members first, each Weakness once. `member_entries_of` returns
    # the Categories themselves.
    def members_of(id : Int, resolve_categories : Bool = false) : Array(Weakness)
      ids = member_ids_of(id)
      return ids.compact_map { |m| find(m) } unless resolve_categories
      found = [] of Weakness
      seen = Set(Int32).new
      narrow_id(id).try { |i| seen << i }
      queue = Deque{ids}
      while level = queue.shift?
        level.each do |m|
          next unless seen.add?(m)
          if w = find(m)
            found << w
          elsif cat = category(m)
            queue << member_ids_of(cat.id)
          end
        end
      end
      found
    end

    def members_of(id : String, resolve_categories : Bool = false) : Array(Weakness)
      i = CWE.parse_id?(id) || return [] of Weakness
      members_of(i, resolve_categories)
    end

    private def member_ids_of(id : Int) : Array(Int32)
      entry = category(id) || view(id) || return [] of Int32
      ids = entry.member_ids
      ids.concat(entry.implicit_member_ids) if entry.is_a?(View)
      if members = @inverse_members[entry.id]?
        ids.concat(members)
      end
      ids.uniq!
    end

    # Filters

    def with_abstraction(level : Abstraction) : Array(Weakness)
      @sorted.select { |w| w.abstraction == level }
    end

    def with_status(status : Status) : Array(Weakness)
      @sorted.select { |w| w.status == status }
    end

    # Relationships

    # Direct parents of `id` per `ChildOf` and inverse `ParentOf` edges. When
    # `view_id` is given, only edges declared in that CWE view are returned
    # (CWE catalog records the same parent twice when it appears in multiple
    # views — view 1000 vs 1003 most commonly).
    def parents_of(id : Int, view_id : Int? = nil) : Array(Weakness)
      w = find(id) || return [] of Weakness
      parents = [] of Weakness
      vid = narrow_id(view_id) if view_id
      return parents if view_id && !vid

      each_parent_relation(w) do |r|
        next if vid && r.view_id != vid
        if parent = find(r.cwe_id)
          parents << parent
        end
      end
      # Most entries have one parent or the same parent in two views.
      return parents if parents.size < 2
      if parents.size == 2
        parents.pop if parents[0].id == parents[1].id
        return parents
      end
      parents.uniq!(&.id)
    end

    # String-id forms of the traversal API, so callers holding a `"CWE-79"`
    # can walk the hierarchy without converting first — the same way `find`,
    # `category`, `view` and `entry` already accept either form. An id that
    # does not parse is a miss, not an error.
    def parents_of(id : String, view_id : Int? = nil) : Array(Weakness)
      i = CWE.parse_id?(id) || return [] of Weakness
      parents_of(i, view_id)
    end

    # Direct children of `id`. Resolved via the pre-built children index in
    # O(children); when `view_id` is given, only children whose `ChildOf`
    # edge belongs to that view are returned. The returned array is a copy of
    # the index bucket, so mutating it does not disturb the catalog.
    #
    # An id that is not itself a weakness in this catalog is a miss, the same
    # way `parents_of` reports one: the two are inverse walks over the catalog's
    # entries, so a dangling `ChildOf` target must not resolve in one direction
    # only. (MITRE's catalog has no dangling targets; a hand-built or filtered
    # document can.)
    def children_of(id : Int, view_id : Int? = nil) : Array(Weakness)
      target = narrow_id(id) || return [] of Weakness
      kids = child_bucket(target) || return [] of Weakness
      if v = view_id
        vid = narrow_id(v) || return [] of Weakness
        return kids.select do |w|
          parent_in_view?(w, target, vid)
        end
      end
      kids.dup
    end

    private def parent_in_view?(w : Weakness, target : Int32, vid : Int32) : Bool
      each_parent_relation(w) { |r| return true if r.cwe_id == target && r.view_id == vid }
      false
    end

    # Only internal readers can borrow a bucket. A dangling parent is a miss.
    private def child_bucket(target : Int32) : Array(Weakness)?
      @children_index[target]? if @by_id.has_key?(target)
    end

    def children_of(id : String, view_id : Int? = nil) : Array(Weakness)
      i = CWE.parse_id?(id) || return [] of Weakness
      children_of(i, view_id)
    end

    # Use the result itself as a FIFO. Each level ends at the size before
    # expansion, and shared neighbors enter the queue only once.
    private def breadth_first(id : Int, max_depth : Int, &) : Array(Weakness)
      result = [] of Weakness
      return result if max_depth <= 0

      seen = Set(Int32).new
      visit = ->(w : Weakness) do
        result << w if seen.add?(w.id)
        nil
      end
      yield id, visit
      cursor = 0
      depth = 1
      while cursor < result.size && depth < max_depth
        limit = result.size
        while cursor < limit
          yield result[cursor].id, visit
          cursor += 1
        end
        depth += 1
      end
      result
    end

    # All ancestors (transitive closure of `ChildOf`), nearest first.
    # `max_depth` guards against pathological catalogs; the real CWE has
    # chains of length 3-4. `view_id` filters edges to a single CWE view.
    def ancestors_of(id : Int, view_id : Int? = nil, max_depth : Int = 32) : Array(Weakness)
      vid = narrow_id(view_id) if view_id
      return [] of Weakness if view_id && !vid
      breadth_first(id, max_depth) do |current, visit|
        next unless node = find(current)
        each_parent_relation(node) do |relation|
          next if vid && relation.view_id != vid
          find(relation.cwe_id).try { |parent| visit.call(parent) }
        end
      end
    end

    def ancestors_of(id : String, view_id : Int? = nil, max_depth : Int = 32) : Array(Weakness)
      i = CWE.parse_id?(id) || return [] of Weakness
      ancestors_of(i, view_id, max_depth)
    end

    # All descendants (transitive closure of children), nearest first.
    def descendants_of(id : Int, view_id : Int? = nil, max_depth : Int = 32) : Array(Weakness)
      target = narrow_id(id) || return [] of Weakness
      vid = narrow_id(view_id) if view_id
      return [] of Weakness if view_id && !vid
      breadth_first(target, max_depth) do |current, visit|
        child_bucket(current).try &.each do |child|
          visit.call(child) unless vid && !parent_in_view?(child, current, vid)
        end
      end
    end

    def descendants_of(id : String, view_id : Int? = nil, max_depth : Int = 32) : Array(Weakness)
      i = CWE.parse_id?(id) || return [] of Weakness
      descendants_of(i, view_id, max_depth)
    end

    # The pillar (top-level entry) reached by walking `ChildOf` edges from
    # `id`. Returns the entry itself if it is already a `Pillar`. Returns
    # nil if `id` is not in the catalog. If no `Pillar` is reachable at all the
    # most distant ancestor is returned instead (some chains top out at a
    # `Class` rather than a `Pillar`).
    #
    # An entry frequently has several parents, and they do not all lead to the
    # same pillar, so the walk follows MITRE's own ordering: Research-view
    # (`view 1000`) edges before edges borrowed from another view, and the
    # `Primary` ordinal before the secondary ones. CWE-15, for example, is
    # `ChildOf` CWE-642 in view 1000 and `ChildOf` CWE-20 in view 700 (7PK);
    # only the first belongs to the hierarchy that pillars are defined in.
    def pillar_of(id : Int) : Weakness?
      w = find(id) || return
      return w if w.abstraction == Abstraction::Pillar
      # With one distinct parent per step, both traversal orders agree.
      # A branch falls back to the ranked walk from the original entry.
      # Save the bounded path so a long chain does not need a second walk.
      path = StaticArray(Int32, 32).new(0)
      current = w
      path.size.times do |depth|
        path[depth] = current.id
        parent_id = nil
        each_parent_relation(current) do |edge|
          return ranked_pillar(w) if parent_id && parent_id != edge.cwe_id
          parent_id = edge.cwe_id
        end
        parent = parent_id.try { |target| find(target) }
        return current.id == w.id ? nil : current unless parent
        return parent if parent.abstraction == Abstraction::Pillar
        return ranked_pillar(w) if parent.id == w.id || parent.id == current.id
        current = parent
      end
      # A repeated final ID implies a cycle. Otherwise the last visited
      # parent is exactly the depth-limited ancestor fallback.
      path.includes?(current.id) ? ranked_pillar(w) : current
    end

    private def ranked_pillar(w : Weakness) : Weakness?
      # `reject` matters only for a cyclic document, where the walk can come
      # back around to the entry itself — which is not one of its ancestors.
      pillar_from(w, {w.id => 0}, 1) ||
        ancestors_of(w.id).reject! { |a| a.id == w.id }.last?
    end

    # Depth-first search for the nearest `Pillar` in parent priority
    # order. Revisit a node only when a shorter path gives it more depth
    # to explore. `max_depth` mirrors the guard on
    # `ancestors_of`; the real CWE hierarchy is 3-5 levels deep.
    private def pillar_from(w : Weakness, seen : Hash(Int32, Int32), depth : Int32,
                            max_depth : Int32 = 32) : Weakness?
      return if depth > max_depth
      each_ranked_parent(w) do |r|
        parent = find(r.cwe_id)
        next unless parent
        next if (previous_depth = seen[parent.id]?) && previous_depth <= depth
        seen[parent.id] = depth
        return parent if parent.abstraction == Abstraction::Pillar
        if found = pillar_from(parent, seen, depth + 1, max_depth)
          return found
        end
      end
      nil
    end

    # `ChildOf` edges of `w`, most authoritative first. Ties keep the order the
    # catalog declared them in, so the walk is deterministic.
    private def each_ranked_parent(w : Weakness, & : Related ->) : Nil
      # Visit priority groups lazily so a successful branch can stop the
      # walk without building partitions or a combined ranking array.
      {true, false}.each do |research|
        {true, false}.each do |primary|
          each_parent_relation(w) do |relation|
            next unless (relation.view_id == RESEARCH_VIEW_ID) == research
            yield relation if relation.primary? == primary
          end
        end
      end
    end

    private def each_parent_relation(w : Weakness, & : Related ->) : Nil
      w.each_related_with("ChildOf") { |r| yield r }
      @inverse_parents[w.id]?.try &.each { |r| yield r }
    end

    def pillar_of(id : String) : Weakness?
      i = CWE.parse_id?(id) || return
      pillar_of(i)
    end

    # Search

    # Case-insensitive substring search over name + description + extended
    # description + technical nuance + alternate terms. Returns matches in id
    # order.
    def search(query : String) : Array(Weakness)
      q = query.downcase.strip
      return [] of Weakness if q.empty?
      @sorted.select { |w| matches?(w, q) }
    end

    # Like `search` but returns only entries with at least one hit in the
    # `name` field. Useful when callers want strong matches only.
    def search_by_name(query : String) : Array(Weakness)
      q = query.downcase.strip
      return [] of Weakness if q.empty?
      @sorted.select { |w| includes_folded?(w.name, q) }
    end

    # The query is already lowercased. Scan short ASCII patterns in
    # place, keeping Unicode folding and long substring searches in String.
    private def includes_folded?(text : String, query : String) : Bool
      return true if query.empty?
      unless query.bytesize <= 32 && text.ascii_only?
        return text.downcase.includes?(query)
      end

      first = query.byte_at(0)
      limit = text.bytesize - query.bytesize
      start = 0
      while start <= limit
        if text.byte_at(start).chr.downcase(:ascii).ord == first
          offset = 1
          while offset < query.bytesize && text.byte_at(start + offset).chr.downcase(:ascii).ord == query.byte_at(offset)
            offset += 1
          end
          return true if offset == query.bytesize
        end
        start += 1
      end
      false
    end

    private def matches?(w : Weakness, q : String) : Bool
      return true if includes_folded?(w.name, q)
      if d = w.description
        return true if includes_folded?(d, q)
      end
      if d = w.extended_description
        return true if includes_folded?(d, q)
      end
      if d = w.technical_nuance
        return true if includes_folded?(d, q)
      end
      w.alternate_terms.any? do |t|
        includes_folded?(t.term, q) ||
          (t.description.try { |d| includes_folded?(d, q) } || false)
      end
    end
  end
end
