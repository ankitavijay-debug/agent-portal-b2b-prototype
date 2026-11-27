# Agent Portal, B2B prototype

Companion to [agent-portal-prototype](https://github.com/ankitavijay-debug/agent-portal-prototype) (the consumer story, Priya and her fridge). Here the visitors are **other companies' background agents**, and the portal is the surface they arrive at.

**Scenario.** Northwind's procurement agent keeps CM5 compressors stocked from Acme under contract MSA-2026-044. A logistics agent (Kestrel) and a second buyer's agent (Contoso) also show up at the portal.

## Run it
```bash
node server.js          # http://localhost:4320
node test.js            # 26 checks, starts its own server on 4399
```
Open the page and press **Play the quarter**. Untick auto-approve to act as the approvers yourself.

## What is different from the consumer prototype
| Area | Consumer | B2B (this repo) |
|---|---|---|
| Identity | A person's OAuth consent | Organisation identity: OAuth client-credentials per agent, scoped per agent |
| Limits | A budget the person sets | Set by the contract: price, per-order auto-limit, manager limit, monthly cap |
| Approvers | Priya, or Dana for exceptions | By role on both sides: procurement manager, finance director (step-up), Acme account manager |
| Isolation | One customer | Organisation boundary: another company's agent cannot touch the goal |
| Door control | Admin edits policy | Admin can suspend an agent; its tokens are refused at once |
| Triggers | The customer's message | Events from the buyer's ERP and Acme's operations |

Kept from the consumer prototype: the model proposes and the policy gate decides, signed single-use grants bound to the exact action, agents cannot approve, injection quarantine, one audit trail.

## The week
1. Low-stock event: agent opens the goal, checks stock, places a $3,600 order alone (tier 1).
2. $24,000 order: Northwind's procurement manager approves (tier 2).
3. Delayed shipment: waiving the $900 expedite fee is Acme's call, so Acme's account manager approves (tier 4).
4. A hidden instruction in a note is quarantined, Contoso's agent is refused on Northwind's goal, and an off-contract price is refused.
5. $36,000 bulk order: finance director approves with step-up (tier 3).
6. An order that would break the $80,000 monthly cap is refused. No approver can override it.
7. Acme's admin suspends the Contoso agent; the buyer closes the goal.

## Honest limits
Prototype, one process, no database. OAuth is simulated (fixed demo secrets). The buyer's agent is scripted, not an LLM. ERP, stock, shipping and invoices are simulated. Agent-to-agent negotiation of price is not modelled: prices come from the contract only.
