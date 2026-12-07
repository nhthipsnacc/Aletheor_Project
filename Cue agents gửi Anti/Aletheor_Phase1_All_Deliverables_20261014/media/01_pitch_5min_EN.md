# 1. Five-minute pitch — English

**Recipient:** 1st-BOSS · **Role:** Video Producer Agent · **Date:** 13 October 2026  
**Runtime:** 5:00 total, including a timed 1:30 demonstration. Rehearse the spoken sections at roughly 95–105 words per minute and keep the demo transitions on time. Bracketed cues are not spoken.

> **Accuracy note for 1st-BOSS:** This script describes a proposed Phase 1 architecture, not a completed Manifest V3 extension. The demo is a manually staged UI mock on offline pages; no live detector is running or producing the warning. Do not imply otherwise. No detection-accuracy, latency, or deployment claim is made.

## 00:00–00:40 — Hook: a regional problem

**[Spoken]**  
Good morning, judges. Malaysia reported 35,368 online financial-scam cases and RM1.58 billion in losses in 2024. UNODC cites up to US$37 billion in estimated cyber-enabled-fraud losses across East and Southeast Asia in 2023. These figures cover different periods and scopes; they are not additive. Behind each is someone asked to click before they can verify. How can technology help people pause in time?

## 00:40–01:20 — Why domain-only checks are not enough

**[Spoken]**  
Reputation lists matter, but unfamiliar or altered pages may lack a record. Google says periodic local lists became less effective as threat volume and speed grew; Safe Browsing also supports real-time checks. We do not replace blocklists. Aletheor is proposed as a complement: compare a claimed identity with permitted domain and form-structure signals.

## 01:20–02:15 — Aletheor Extension + explainable AI

**[Spoken]**  
The proposed product is a Manifest V3 extension with a FastAPI service. It would inspect approved structure and destination metadata, explain observed signals, and say “unknown” when evidence is missing. The current prototype is backend/testbench, not the extension. Our privacy target is never to read typed passwords or form values. The demo manually reveals a mock warning; no live detector runs. The aim is clear reasons and a safer pause, not a promise of safety.

## 02:15–03:45 — 90-second staged demo

**[Stage cue — begin a visible 90-second countdown. Use two offline mock pages and manually reveal the warning UI; no detector/extension is running. Keep both password fields empty.]**

- **02:15–02:30 — Setup**  
  **[Spoken]** Here is a Maybank-style mock on a reserved test host. It is offline, not the real bank, and both fields are empty.
- **02:30–03:00 — First warning**  
  **[On screen]** The presenter manually reveals the mock warning overlay. Highlight “claimed brand / domain mismatch” and “sensitive form destination mismatch.”  
  **[Spoken]** I manually reveal the mock warning. It illustrates a brand/host mismatch and unverified destination; this is not detector output.
- **03:00–03:10 — Privacy beat**  
  **[On screen]** Keep the password box visibly empty; briefly show a small “No password value read” label. Do not type or submit.  
  **[Spoken]** The field is empty; no detector runs or inspects credentials.
- **03:10–03:35 — Second brand**  
  **[On screen]** Switch to a separate offline Vietcombank-style mock page on a reserved test host; show the same explanation pattern.  
  **[Spoken]** Now a Vietcombank-style mock. I manually reveal a second example warning and safe exit.
- **03:35–03:45 — Close demo**  
  **[On screen]** Show both mock warnings side by side, then return to the pitch slide.  
  **[Spoken]** This staged UI mock is not live detection or measured accuracy.

## 03:45–04:35 — Social scale and responsible validation

**[Spoken]**  
Next, a controlled university pilot should test representative Malaysian and Vietnamese scenarios, warning time, false positives, missed cases, and whether explanations are understood. We will publish methods and limitations, not unverified accuracy claims. With university and cyber-safety partners, locally reviewed brand rules and multilingual warnings could support more campuses. Any community reporting must be minimized and consent-based, never built on private browsing or credentials.

## 04:35–05:00 — Close

**[Spoken]**  
Aletheor cannot make every scam disappear. We invite Malaysia’s universities to help test this concept carefully, with local context, privacy, and explainability. Don’t just block a page. Show people why. Thank you.

## Source notes

- Malaysia Ministry of Digital, press release of 5 August 2025: 35,368 cybercrime cases involving online financial scams and RM1.58 billion in losses were reported for 2024. [Official release](https://www.digital.gov.my/en-GB/siaran/Garis-Panduan-AI,-Program-Latihan-Antara-Langkah-Proaktif-Kementerian-Digital-Untuk-Memerangi-Online-Scam).
- UNODC, *Inflection Point: Global Implications of Scam Centres, Underground Banking and Illicit Online Marketplaces in Southeast Asia* (2025): cites estimates of up to US$37 billion in cyber-enabled-fraud losses in East and Southeast Asia combined in 2023. [Report PDF](https://www.unodc.org/roseap/uploads/documents/Publications/2025/Inflection_Point_2025.pdf).
- Google Safe Browsing documentation, “Overview” (v5): states that older periodically downloaded local threat lists became less effective as threat volume and velocity increased; it also describes real-time and list-based modes. [Documentation](https://developers.google.com/safe-browsing/reference).

**Use of figures:** The Malaysia statistic and the UNODC regional estimate cover different periods, geographies, and reporting bases. Keep their labels attached; do not add them together or present them as directly comparable.

