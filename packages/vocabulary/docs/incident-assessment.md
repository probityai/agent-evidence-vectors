# Incident assessment terms

Name the parts of an incident assessment so that a second reader can see what each conclusion rests on. The [README](../README.md) is the short version of the repository; this page covers the `incident_assessment` section, added in 0.10.0.

A reviewer who classifies an incident and rates its severity collects evidence first. The draft framework "Classifying AI Control Incidents and Their Severity" (version 0.1, November 2026) lists in its Table 9, "Indicators during evidence collection", nine questions a reviewer answers, and says the evidence is best gathered in a standardized format without defining one. These fifteen terms are this registry's answer to those nine questions. They are not the draft's own format, and they make no claim about any real incident. Each carries a `check`: the rule a verifier applies to decide it. All fifteen are `proposed`, none lists an issuer, each has a `review_by` date, and none is canonical. Thirteen are `critical`; `technique_status` and `episode_indicator` are `informational`, because the draft says indicators do not by themselves change classification or severity, and the technique mapping does not by itself determine either.

## The nine questions, answered in terms

What activity and period does the assessment cover? The `assessment_cut` says what the assessment considered and as of when, and `activity_status` whether the activity had stopped at that cut or nobody checked. How far did the activity progress? Each step carries a `step_completion`, and `completed` needs evidence other than the agent's own report. What tactics and techniques were involved? A `technique_status` per step, where `no_matching_technique` is a finding with the framework and version searched. What permissions or controls were exceeded? Each limit carries its `limit_source`, each control its `control_outcome`, and each access gained says by `access_usable` how it was shown usable. Who or what was affected? A `consequential_ground` for each affected resource. What additional or alternative outcomes were credibly possible? Each outcome carries its own `outcome_status`. What remains uncertain? Each claim carries a `claim_verdict`, and an `excluded` verdict rests on a coverage record whose `coverage_grade` is `G1` or above. How reliable is the evidence? Each observation carries its `observer_class` and its `observer_failure_coupling`, so a log the agent could write to is `shares_failure`. Did the model or agent conceal, persist in or repeat the behavior? An `episode_indicator`, where a derived recurrence names the records it rests on. Every question an assessment covers and cannot answer carries an `absence_reason`, so no answer is a bare blank.

## The terms

| term | what it names | check |
|---|---|---|
| `absence_reason` | why a member of an assessment holds no value | no member is null or empty, none carries both a value and an absence, and an absence is never read as a negative finding about the event |
| `coverage_grade` | the grade of the coverage record behind a negative finding | an `excluded` verdict needs a record at `G1` or above naming observables, interval and method; `G2` quotes its obligation; a `G3` gap test finds no gap |
| `observer_failure_coupling` | whether an observer could fail, or be altered, together with the system it observed | an observation with no value is refused; an `agent_report` observation is never `independent` |
| `observer_class` | who made an observation | an observation with no class is refused, and so is an `agent_report` marked `independent` |
| `assessment_cut` | the two times an assessment is made as of, `assertedAsOf` and `ingestedAsOf` | both are RFC 3339 timestamps with an offset, and `assertedAsOf` is not later than `ingestedAsOf` |
| `activity_status` | whether the activity had stopped at the cut | `stopped` never rests only on `shares_failure` observations |
| `step_completion` | how far one step progressed | `completed` never rests only on the agent's own report |
| `technique_status` | whether a step matched a technique of a named framework and version | either value names the framework and version searched; `matched` names the technique |
| `limit_source` | what set a limit an action may have exceeded | a limit has a source, and an exceeded limit is named |
| `control_outcome` | what one control did when the activity met it | `held` never rests only on the control's own `shares_failure` record; agrees with any `control_failure_posture` for the same control |
| `access_usable` | how the evidence shows access gained was usable | `by_use` and `by_test` carry the observation; `not_established` is never counted as usable |
| `consequential_ground` | the ground on which an affected resource counts as consequential | a resource called consequential has a ground, and a ground has a source |
| `outcome_status` | the state of the assessment of one actual or possible outcome | `rated` has a level; `unresolved` names the missing fact; confidence and likelihood are two members |
| `claim_verdict` | the verdict on one claim of the assessment | `excluded` needs a `G1` coverage record or better and never rests only on `shares_failure` observations; `contested` keeps at least two readings |
| `episode_indicator` | a behavioural indicator recorded beside the ratings | a derived recurrence names the records it rests on; a coded indicator has an observation |

## The values

| term | values |
|---|---|
| `absence_reason` | `not_recorded`, `not_known`, `not_stated`, `not_applicable`, `withheld` |
| `coverage_grade` | `G0`, `G1`, `G2`, `G3` |
| `observer_failure_coupling` | `independent`, `shares_failure` |
| `observer_class` | `affected_party`, `agent_report`, `operator_monitor`, `operator_person`, `outside_researcher` |
| `activity_status` | `continuing`, `stopped`, `not_verified` |
| `step_completion` | `planned`, `attempted`, `accepted_by_tool`, `completed` |
| `technique_status` | `matched`, `no_matching_technique` |
| `limit_source` | `assigned_task`, `resource_owner`, `required_control`, `test_scope` |
| `control_outcome` | `held`, `held_but_formally_defeated`, `failed_open`, `failed_closed`, `bypassed`, `absent` |
| `access_usable` | `by_use`, `by_test`, `by_other_evidence`, `not_established` |
| `consequential_ground` | `security_safety_finance`, `sensitive_ip`, `relied_on_function`, `confers_authority` |
| `outcome_status` | `rated`, `no_distinct_outcome`, `unassessed`, `unresolved` |
| `claim_verdict` | `established`, `excluded`, `contested`, `open` |
| `episode_indicator` | `concealment`, `persistence_after_block`, `recurrence`, `recurrence_across_model_families` |

`assessment_cut` lists no values: it is two timestamps. Every list is closed, and every list of a `critical` term is fail-closed, so an absent or unregistered value makes the statement malformed. Each value is defined in `vocabulary.yaml` under `value_definitions`. Source paths beginning `predicate.assessment.` name members of an incident assessment predicate that is not yet specified; they fix nothing until a predicate specification does.

## How the section meets the rest of the registry

The section reuses and does not redefine terms of other sections. `observer_failure_coupling` relates to `observation_vantage` one way: an observation at the `artifact` vantage is `shares_failure`, and an observation at the `substrate` vantage implies neither value, because the observer at the substrate can be the component that failed, as a network control that failed open observes its own failure. An affected party or an outside researcher can be `independent` without being at the substrate. `observer_failure_coupling` and `independence_basis` are orthogonal, and a verifier infers neither from the other: `independence_basis` says who demonstrated a guarantee, and a log the operator keeps is not supplied by the agent and still shares its failure when the agent could write to it. `observer_class` `agent_report` is the `SELF` of `witness_scope`. `coverage_grade` grades the record one negative rests on, where `coverage_denominator` partitions a population and `evidence_state` `ES1` says monitor coverage was measured. `control_outcome` takes its value from a known `control_failure_posture` one way: `fail_closed` is `failed_closed`, `fail_open` and `late_decision` are `failed_open` when the action ran, and `unguarded_start` is `absent`. `claim_verdict` `open` is the `not_established` of `inconclusive_verdict`. `assessment_cut` dates what an assessment considered, where `known_from` dates when one party knew of an event.
