# SPDX-License-Identifier: Apache-2.0
"""A standalone verifier for Seal proofs, written from docs/ARCHITECTURE.md.

It shares no code with the seal package, so that a proof can be checked without trusting
the software that made it, and so that each one tests the other.
"""
