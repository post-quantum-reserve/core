import WireCodec

open WireCodec

/- Statement pinning (PR #81 pattern): each `example` pins the
registered statement definition to its proved theorem, so a statement
edit without a matching proof fails elaboration. -/

example : ExactBijectionStmt := exact_bijection
example : NonMalleabilityStmt := non_malleability
example : EncodeInjectiveStmt := encode_injective
example : PayloadCodecsBijectiveStmt := payload_codecs_bijective
example : HeaderLengthStmt := header_length
example : CompactSizeMinimalStmt := compactSize_minimal
example : NBitsCanonicalStmt := nBits_canonical
example : SighashInjectiveStmt := sighash_injective
example : SighashLengthStmt := sighash_length
example : CoinbaseHeightSeparationStmt := coinbase_height_separation
example : DomainTagRegistryStmt := domain_tag_registry
example : IdentifierPreimagesStmt := identifier_preimages
example : SubDigestPreimagesStmt := subdigest_preimages
example : TransactionRejectsMismatchStmt := transaction_rejects_mismatch
example : PayloadLengthsStmt := payload_lengths

#print axioms WireCodec.exact_bijection
#print axioms WireCodec.non_malleability
#print axioms WireCodec.encode_injective
#print axioms WireCodec.payload_codecs_bijective
#print axioms WireCodec.header_length
#print axioms WireCodec.compactSize_minimal
#print axioms WireCodec.nBits_canonical
#print axioms WireCodec.sighash_injective
#print axioms WireCodec.sighash_length
#print axioms WireCodec.coinbase_height_separation
#print axioms WireCodec.domain_tag_registry
#print axioms WireCodec.identifier_preimages
#print axioms WireCodec.subdigest_preimages
#print axioms WireCodec.transaction_rejects_mismatch
#print axioms WireCodec.payload_lengths
#print axioms WireCodec.seq_law1
#print axioms WireCodec.seq_law2
#print axioms WireCodec.depSeq_law1
#print axioms WireCodec.depSeq_law2
#print axioms WireCodec.mapIso_law1
#print axioms WireCodec.mapIso_law2
#print axioms WireCodec.refine_law1
#print axioms WireCodec.refine_law2
#print axioms WireCodec.vecBounded_law1
#print axioms WireCodec.vecBounded_law2
#print axioms WireCodec.vecBoundedNonEmpty_law1
#print axioms WireCodec.vecBoundedNonEmpty_law2
#print axioms WireCodec.taggedSum_law1
#print axioms WireCodec.taggedSum_law2
#print axioms WireCodec.domainByte_law1
#print axioms WireCodec.domainByte_law2
#print axioms WireCodec.natLE_law1
#print axioms WireCodec.natLE_law2
#print axioms WireCodec.compactSize_law1
#print axioms WireCodec.compactSize_law2
#print axioms WireCodec.mersenne31_law1
#print axioms WireCodec.mersenne31_law2
#print axioms WireCodec.nBits_law1
#print axioms WireCodec.nBits_law2
#print axioms WireCodec.schemeId_law1
#print axioms WireCodec.schemeId_law2
#print axioms WireCodec.blockHeader_law1
#print axioms WireCodec.blockHeader_law2
#print axioms WireCodec.txOut_law1
#print axioms WireCodec.txOut_law2
#print axioms WireCodec.txIn_law1
#print axioms WireCodec.txIn_law2
#print axioms WireCodec.baseTx_law1
#print axioms WireCodec.baseTx_law2
#print axioms WireCodec.inputWitness_law1
#print axioms WireCodec.inputWitness_law2
#print axioms WireCodec.txWitness_law1
#print axioms WireCodec.txWitness_law2
#print axioms WireCodec.transaction_law1
#print axioms WireCodec.transaction_law2
#print axioms WireCodec.block_law1
#print axioms WireCodec.block_law2
#print axioms WireCodec.sighash_law1
#print axioms WireCodec.sighash_law2
#print axioms WireCodec.encList_injective
