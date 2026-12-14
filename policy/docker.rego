# Politiques pour les Dockerfiles (format du parseur dockerfile de Conftest).
package docker

import rego.v1

from_images := [lower(i.Value[0]) | some i in input; i.Cmd == "from"]

users := [i.Value[0] | some i in input; i.Cmd == "user"]

pinned(img) if contains(img, "@sha256:")

pinned(img) if img == "scratch"

# Une image doit être reproductible : digest de préférence, jamais « latest » ni sans tag.
deny contains msg if {
	some img in from_images
	not pinned(img)
	endswith(img, ":latest")
	msg := sprintf("image « latest » interdite : %s", [img])
}

deny contains msg if {
	some img in from_images
	not pinned(img)
	not contains(img, ":")
	not startswith(img, "$")
	msg := sprintf("image sans tag ni digest : %s", [img])
}

warn contains msg if {
	some img in from_images
	not pinned(img)
	contains(img, ":")
	not endswith(img, ":latest")
	msg := sprintf("image épinglée par tag seulement, préférer un digest : %s", [img])
}

# Le conteneur final ne tourne pas en root.
deny contains "aucune instruction USER : le conteneur tournerait en root" if {
	count(users) == 0
}

deny contains "le dernier USER est root" if {
	count(users) > 0
	last := users[count(users) - 1]
	last in {"root", "0", "0:0"}
}

# ADD depuis une URL : contenu non vérifié téléchargé au build.
deny contains msg if {
	some i in input
	i.Cmd == "add"
	some v in i.Value
	regex.match(`^https?://`, v)
	msg := sprintf("ADD depuis une URL interdit, utiliser une étape vérifiée (checksum) : %s", [v])
}
