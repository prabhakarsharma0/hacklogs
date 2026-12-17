---
title: The Day the Internet Thought RSA-2048 Was Broken (And What Actually Happened)
seo_title: RSA-2048 Rumour: What the Research Actually Found
description: An unverified RSA-2048 rumour spread after an AI breakthrough claim. Here is what Reuters, Anthropic and US cybersecurity agencies actually confirmed.
focus_keyword: RSA-2048 broken rumour
category: Security Analysis
difficulty: Medium
date: 2026-12-07T08:55:00.000+05:30
report_type: Security Analysis
severity: Analysis
references:
  - https://www.reuters.com/business/media-telecom/german-cybersecurity-agency-examines-claim-rsa-2048-encryption-was-cracked-2026-11-30/
  - https://www.anthropic.com/news/joint-statement-cryptography
  - https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
  - https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
---
## Introduction

At the end of November 2026, posts on social media claimed that a leading AI lab might have found a way to break RSA-2048.

The rumour gained attention after Elon Musk replied that he had heard the claim from a few people. His comment did not provide technical evidence, identify a research result or establish that RSA had been broken.

Reuters reported that no AI lab had publicly claimed to have broken RSA-2048. Germany's Federal Office for Information Security (BSI) said its cryptography experts were reviewing the unverified claims. That was a review of a rumour, not confirmation of a successful attack.

The distinction matters: a security claim spreading online is not the same thing as a cryptographic break demonstrated by researchers.

## The RSA-2048 Claim Was Not Established

RSA-2048 is a widely used public-key cryptographic algorithm. Its security relies on the difficulty of factoring a sufficiently large composite number into its prime factors.

The November 2026 discussion did not produce public evidence that an attacker or AI system had factored an RSA-2048 key, forged an RSA signature, or decrypted traffic protected by RSA.

No AI lab publicly announced that it had broken RSA-2048. Musk's comment only acknowledged hearing the rumour. The BSI review also did not amount to a finding that RSA had been compromised.

The accurate conclusion from the public record is therefore narrower than the viral headline: the claim was unverified, and no practical RSA-2048 break was publicly demonstrated.

## What the Cryptography Research Actually Said

On December 5, 2026, Anthropic and OpenAI published a joint statement about separate discoveries made while testing unreleased AI models.

The companies said their researchers had found weaknesses in some cryptography currently in use. They described these as weaknesses in underlying mathematics that had always existed, rather than a newly demonstrated RSA-2048 break.

The statement also made two important distinctions:

- The reported findings did not affect NIST's post-quantum cryptography standards.
- The companies did not assess the findings as an immediate threat to the public.

The statement said the discoveries had been reported to the US government and that the companies were coordinating on responsible disclosure and defensive preparation.

This is different from saying that AI had cracked RSA or that deployed post-quantum algorithms had been broken.

## Do Not Confuse the Findings With Lattice Research

Anthropic also published research papers on lattice cryptography around this period. Its December 5 statement explicitly said the previously disclosed cryptographic weaknesses were unrelated to those lattice papers.

That matters because lattice-based algorithms are part of the foundation for modern post-quantum standards. A theoretical result about a mathematical problem is not automatically a practical attack against a standardised algorithm or a deployed cryptographic implementation.

It is inaccurate to describe the November rumour as proof that ML-KEM or ML-DSA had been broken. The joint statement says the reported weaknesses do not affect NIST's post-quantum standards.

## What Government Agencies Said

On December 2, 2026, the Office of the National Cyber Director, NSA and CISA published a joint statement about recent advances in cryptographic and cybersecurity capabilities.

Their assessment, made in consultation with technology companies, was that the advances did not present an immediate and widespread threat to the cryptography under discussion. The agencies nevertheless called for faster coordination and upgrades to digital infrastructure.

The NSA separately advised owners, operators and vendors of National Security Systems to accelerate their transition to post-quantum cryptography.

These messages are compatible: there was no public evidence of an immediate, widespread cryptographic break, but organisations should not delay planned cryptographic modernisation.

## The Real Long-Term Concern: Harvest Now, Decrypt Later

One reason to prepare for post-quantum cryptography is the risk often called Harvest Now, Decrypt Later.

An adversary may collect encrypted information today and retain it in the hope that future capabilities could make some of it decryptable. This is especially relevant to information that must remain confidential for many years.

This is a long-term migration and data-protection concern. It is not evidence that RSA-2048 was broken in November 2026.

## What Security Teams Should Do

1. **Do not react to viral claims alone.** Verify cryptographic incidents through vendors, standards bodies and national cybersecurity agencies.
2. **Inventory cryptographic dependencies.** Identify where RSA, elliptic-curve cryptography, TLS certificates, signing keys and other public-key systems are used.
3. **Plan a controlled post-quantum migration.** Follow NIST standards and vendor guidance; test interoperability before changing production systems.
4. **Prioritise long-lived sensitive data.** Assess which information would still be harmful if decrypted years from now.
5. **Keep implementations maintained.** Update cryptographic libraries and platforms through trusted channels. Avoid downloading tools promoted by panic-driven messages.

## Takeaway

The November 2026 RSA-2048 story began as an unverified social-media claim. No AI lab publicly announced that it had broken RSA-2048, and no practical RSA-2048 break was demonstrated in the reporting discussed here.

Anthropic and OpenAI later disclosed separate cryptographic findings, while explicitly saying those findings did not affect NIST's post-quantum standards and were not an immediate public threat.

The right response is neither panic nor complacency: verify claims, protect current systems and prepare for the post-quantum transition using trusted technical guidance.

## Sources and Further Reading

- [Reuters — German cybersecurity agency examines claim RSA-2048 encryption was cracked](https://www.reuters.com/business/media-telecom/german-cybersecurity-agency-examines-claim-rsa-2048-encryption-was-cracked-2026-11-30/)
- [Anthropic and OpenAI — Joint statement on recent advances in cryptography](https://www.anthropic.com/news/joint-statement-cryptography)
- [ONCD, NSA and CISA — Joint statement on recent advances in cryptographic and cybersecurity capabilities](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/)
- [NSA — Advice to accelerate the transition to post-quantum cryptography](https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

---

## Explore More CVE Explained Research

For other evidence-led vulnerability explainers and defensive analysis, browse the [HackLogs CVE Explained archive](https://hacklogs.com/security-intelligence.html).

## Responsible Testing

Follow the program's scope and rules. Do not test systems without authorization. Remove sensitive information before publishing.
