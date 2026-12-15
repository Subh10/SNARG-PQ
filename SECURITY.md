# Security Policy

## Product security objective

SNARG-PQ is intended to become a unified security platform for sovereign institutions and large enterprises, combining active telemetry and agentic-threat defense, AI-assisted AppSec, enterprise governance, approval-controlled automation and cryptographic/PQC intelligence. Security requirements for this target environment—including verified identity, strict tenant isolation, data sovereignty, auditability, least privilege, resilience and accountable response—must be designed in from the start. This statement describes the product objective, not a claim that all capabilities or certifications currently exist.


## Important

This repository contains a working dependency-inventory GitHub Action and an experimental, feature-gated ML-KEM-768 evaluation integration. The evaluation module is not a stable or production-approved cryptographic API. The repository does not provide a production cryptographic service, enterprise PKI, key-management system, or security certification. Do not use the evaluation code to protect production data, keys, identities, or communications.

Do not disclose sensitive key material, credentials, private customer data, or exploit details in public issues.

## Reporting a vulnerability

For a suspected vulnerability in this project, contact the maintainers privately through the security contact mechanism configured on the GitHub repository. Include affected commit/version, impact, reproduction steps, and any suggested mitigation. Do not include secrets or real customer data.

If no private reporting channel is configured, request one through a non-sensitive repository issue without publishing exploit details.

## Security claims

Passing CI, unit tests, fuzz tests, or interoperability vectors does not by itself establish cryptographic security. Security claims require documented assumptions, review, and appropriate independent assessment.
