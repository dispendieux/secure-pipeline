# Politiques pour les workflows GitHub Actions.
# Chaque règle est une leçon d'incident transformée en contrôle automatique.
package workflows

import rego.v1

sha_pinned(ref) if regex.match(`@[0-9a-f]{40}$`, ref)

local_or_docker(ref) if startswith(ref, "./")

local_or_docker(ref) if startswith(ref, "docker://")

# Les tags se déplacent, un SHA de commit non (trivy-action, mars 2026 ; tj-actions, mars 2025).
deny contains msg if {
	some name, job in input.jobs
	some step in job.steps
	ref := step.uses
	not local_or_docker(ref)
	not sha_pinned(ref)
	msg := sprintf("[%s] action non épinglée par SHA de commit complet : %s", [name, ref])
}

deny contains msg if {
	some name, job in input.jobs
	ref := job.uses
	not local_or_docker(ref)
	not sha_pinned(ref)
	msg := sprintf("[%s] workflow réutilisable non épinglé par SHA : %s", [name, ref])
}

# Permissions explicites au niveau du fichier : sinon le GITHUB_TOKEN hérite des droits par défaut du dépôt.
deny contains "le workflow doit déclarer « permissions: » au niveau du fichier (idéalement {})" if {
	not "permissions" in object.keys(input)
}

deny contains msg if {
	input.permissions == "write-all"
	msg := "permissions: write-all est interdit"
}

# pull_request_target exécute du code de PR externe avec des secrets : vecteur classique de compromission.
triggers := t if {
	t := input.on
} else := t if {
	t := input["true"] # YAML 1.1 lit la clé « on » comme le booléen true
}

uses_trigger(name) if {
	is_object(triggers)
	name in object.keys(triggers)
}

uses_trigger(name) if {
	is_array(triggers)
	name in triggers
}

uses_trigger(name) if triggers == name

deny contains "pull_request_target est interdit (exécute du code non fiable avec des secrets)" if {
	uses_trigger("pull_request_target")
}

# Versions de Trivy compromises (GHSA-69fq-xp46-6x23 / CVE-2026-33634).
compromised_trivy := {"0.69.4", "0.69.5", "0.69.6"}

deny contains msg if {
	some name, job in input.jobs
	some step in job.steps
	some v in compromised_trivy
	contains(lower(object.get(step, "run", "")), "trivy")
	contains(object.get(step, "run", ""), v)
	msg := sprintf("[%s] version de Trivy compromise référencée : %s", [name, v])
}

deny contains msg if {
	some name, job in input.jobs
	some step in job.steps
	some v in compromised_trivy
	contains(object.get(step, "uses", ""), "trivy")
	contains(json.marshal(object.get(step, "with", {})), v)
	msg := sprintf("[%s] version de Trivy compromise référencée : %s", [name, v])
}

warn contains msg if {
	some name, job in input.jobs
	some step in job.steps
	contains(object.get(step, "uses", ""), "aquasecurity/")
	msg := sprintf("[%s] action Aqua utilisée : préférer le binaire Trivy vérifié par cosign (scripts/install-tools.sh)", [name])
}
