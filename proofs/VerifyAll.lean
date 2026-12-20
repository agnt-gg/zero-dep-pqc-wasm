import PqcCore.Rigidity
import PqcCore.Arithmetic
import PqcCore.Encryption
import PqcCore.Hardening
import PqcCore.Frodo
import PqcCore.Hqc
import PqcCore.Fortress

/-!
  VerifyAll.lean — Master Lean 4.36.0 verification and axiom audit.
  Audits all 75 kernel-checked theorems across 7 proof modules.
  Every theorem depends strictly on standard Lean axioms
  (`propext`, `Classical.choice`, `Quot.sound`) — ZERO `sorryAx`,
  ZERO `Lean.ofReduceBool` (`native_decide`), ZERO custom axioms.
-/

-- Rigidity (7 theorems)
#print axioms PqcCore.Rigidity.keccak_rc_matches_lfsr
#print axioms PqcCore.Rigidity.boyar_peralta_eq_algebraic
#print axioms PqcCore.Rigidity.boyar_peralta_left_inverse
#print axioms PqcCore.Rigidity.boyar_peralta_injective
#print axioms PqcCore.Rigidity.curve25519_a24_exact
#print axioms PqcCore.Rigidity.curve25519_prime_mod_8
#print axioms PqcCore.Rigidity.x25519_clamp_low_byte_divisible_by_8

-- Arithmetic (14 theorems)
#print axioms PqcCore.Arithmetic.mlkem_q_form
#print axioms PqcCore.Arithmetic.mlkem_q_prime
#print axioms PqcCore.Arithmetic.mlkem_zeta_primitive_256
#print axioms PqcCore.Arithmetic.mlkem_qinv_identity
#print axioms PqcCore.Arithmetic.mlkem_montgomery_congruence
#print axioms PqcCore.Arithmetic.mlkem_inv_n_mont_exact
#print axioms PqcCore.Arithmetic.mlkem_compress_divfree_exact_d1
#print axioms PqcCore.Arithmetic.mlkem_compress_divfree_exact_d5
#print axioms PqcCore.Arithmetic.mlkem_compress_divfree_exact_d11
#print axioms PqcCore.Arithmetic.mlkem_decryption_noise_margin_correct
#print axioms PqcCore.Arithmetic.mldsa_q_prime
#print axioms PqcCore.Arithmetic.mldsa_zeta_primitive_512
#print axioms PqcCore.Arithmetic.mldsa_montgomery_congruence
#print axioms PqcCore.Arithmetic.mldsa_power2round_exact

-- Encryption & Vault (13 theorems)
#print axioms PqcCore.Encryption.ct_eq_iff
#print axioms PqcCore.Encryption.ct_select_bytes_true
#print axioms PqcCore.Encryption.ct_select_bytes_false
#print axioms PqcCore.Encryption.ct_zeroize_spec
#print axioms PqcCore.Encryption.xor_stream_involutive
#print axioms PqcCore.Encryption.gcm_encrypt_decrypt_roundtrip
#print axioms PqcCore.Encryption.gcm_decrypt_rejects_bad_tag
#print axioms PqcCore.Encryption.fo_valid_ciphertext_returns_k_prime
#print axioms PqcCore.Encryption.fo_tampered_ciphertext_returns_k_bar
#print axioms PqcCore.Encryption.vault_seal_open_roundtrip
#print axioms PqcCore.Encryption.vault_rejects_suite_mismatch
#print axioms PqcCore.Encryption.vault_key_commitment_binding
#print axioms PqcCore.Encryption.vault_v2_cmt4_binding

-- Hardening, X25519 5-Limb, NTT Inversion, GCM Bounds & FFI (9 theorems)
#print axioms PqcCore.Hardening.x25519_p4_bias_exact
#print axioms PqcCore.Hardening.x25519_sub_no_underflow
#print axioms PqcCore.Hardening.x25519_carry_wrap_congruence
#print axioms PqcCore.Hardening.mlkem_barrett_congruence
#print axioms PqcCore.Hardening.ntt_butterfly_exact_inversion
#print axioms PqcCore.Hardening.mldsa_center_q_sound
#print axioms PqcCore.Hardening.ffi_ranges_overlap_symmetric
#print axioms PqcCore.Hardening.ffi_ranges_overlap_complete
#print axioms PqcCore.Hardening.aes_gcm_counter_no_wrap

-- FrodoKEM-1344, Triple-Hybrid Sizes, Composite Signatures & Domain Separation (12 theorems)
#print axioms PqcCore.Frodo.frodo_sizes_exact
#print axioms PqcCore.Frodo.frodo_cdf_strictly_increasing_and_saturates
#print axioms PqcCore.Frodo.frodo_cdf_masses_cover_all_inputs
#print axioms PqcCore.Frodo.frodo_sample_magnitude_bounded
#print axioms PqcCore.Frodo.frodo_ct_less_than_exact
#print axioms PqcCore.Frodo.frodo_decode_tolerates_noise
#print axioms PqcCore.Frodo.frodo_decode_margin_tight
#print axioms PqcCore.Frodo.frodo_pack_unpack_roundtrip
#print axioms PqcCore.Frodo.frodo_matrix_index_in_bounds_and_injective
#print axioms PqcCore.Frodo.triple_hybrid_sizes_exact
#print axioms PqcCore.Frodo.kdf_domains_pairwise_distinct
#print axioms PqcCore.Frodo.hybrid_sig_sizes_exact

-- HQC-5 (v5.1.0), Quad-Hybrid Sizes, Barrett Reduction, GF(2^8), RM(1,7) & 6-Suite Domains (8 theorems)
#print axioms PqcCore.Hqc.hqc_sizes_exact
#print axioms PqcCore.Hqc.quad_hybrid_sizes_exact
#print axioms PqcCore.Hqc.hqc_rejection_threshold_exact
#print axioms PqcCore.Hqc.hqc_barrett_reduce_exact
#print axioms PqcCore.Hqc.hqc_gf_alpha_primitive_255
#print axioms PqcCore.Hqc.hqc_gf_inverse_exact
#print axioms PqcCore.Hqc.hqc_rm_code_distance
#print axioms PqcCore.Hqc.all_six_suite_kdf_domains_pairwise_distinct

-- Fortress v2.0 (Nibble-split CLMUL, HQC mask/code, Quad KMAC block, CMT-4, Hybrid Sig, STREAM, X25519, Stack Burn — 12 theorems)
#print axioms PqcCore.Fortress.clmul4_nibble_degree_bound
#print axioms PqcCore.Fortress.clmul4_register_lut_exact
#print axioms PqcCore.Fortress.clmul8_nibble_split_exact
#print axioms PqcCore.Fortress.hqc_last_word_mask_partition
#print axioms PqcCore.Fortress.hqc_concatenated_code_bounds
#print axioms PqcCore.Fortress.kmac256_quad_hybrid_single_block
#print axioms PqcCore.Fortress.apqw_v2_cmt4_non_equivocation
#print axioms PqcCore.Fortress.hybrid_sig_pk_and_context_binding
#print axioms PqcCore.Fortress.hybrid_sig_requires_both_components
#print axioms PqcCore.Fortress.apqs_stream_nonce_injective
#print axioms PqcCore.Fortress.x25519_clamp_high_byte_fixed_msb
#print axioms PqcCore.Fortress.ct_stack_burn_frame_bytes
