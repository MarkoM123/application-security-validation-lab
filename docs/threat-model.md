# Threat Model (Simplified)

## Scope

- `POST /login`
- `GET /api/profile`
- `GET /api/orders`
- `POST /search`
- `POST /contact`

## Assets

- authentication flows and session assumptions
- profile and order data exposure
- application availability and request integrity
- security telemetry quality

## Entry Points and Risks

## `POST /login`

- brute-force style behavior (simulated via rate patterns)
- suspicious payload patterns in credential fields
- malformed JSON or unusual headers

## `GET /api/profile`

- missing auth token attempts
- profile enumeration via `user_id` manipulation
- method misuse attempts

## `GET /api/orders`

- missing auth token attempts
- object identifier range abuse (`order_id`)
- unsafe method expansion

## `POST /search`

- script-like payload markers in query field
- encoded payload anomalies
- content-type mismatch or malformed body shape

## `POST /contact`

- oversized body submissions
- encoded payload anomalies
- malformed payload shape that can create noise or bypasses

## Defensive Controls in This Lab

- path/header/request/API/rate rule sets
- weighted risk scoring
- action model (`ALLOW`, `LOG_ONLY`, `CHALLENGE`, `BLOCK`)
- replay and false-positive analysis workflow

## Assumptions and Constraints

- no real exploit execution
- no real user identity backend integration
- simplified token/auth assumptions for simulation only
- no production traffic telemetry in this lab
