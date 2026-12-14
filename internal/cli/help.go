package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/sgnd/cops/internal/out"
)

// isHelp reports whether args ask for help: --help or -h as a flag of its
// own. After "--" every word belongs to the command. Until flags are in the
// table, the word after a flag without "=" may be that flag's value, so it
// is not read as help.
func isHelp(args []string) bool {
	afterFlag := false
	for _, a := range args {
		switch {
		case a == "--":
			return false
		case afterFlag:
			afterFlag = false
		case a == "--help" || a == "-h":
			return true
		case strings.HasPrefix(a, "-") && !strings.Contains(a, "="):
			afterFlag = true
		}
	}
	return false
}

// helpData is what help says, for an agent's envelope.
type helpData struct {
	Usage    string   `json:"usage"`
	Tier     string   `json:"tier,omitempty"`
	Commands []string `json:"commands,omitempty"`
}

// help says what comes next at the level the words reach. It is the only
// help there is: no help command, no help topics. A word that is not in the
// table is the same usage error it is without --help. command is the
// table's words that were reached.
func (r router) help(args []string) (command string, res Result, err *out.Error) {
	var words []string
	for _, a := range args {
		if a != "--help" && a != "-h" {
			words = append(words, a)
		}
	}
	at, used, path := r.tree.descend(words)
	command = strings.Join(path, " ")
	if at.leaf == nil && used < len(words) && !strings.HasPrefix(words[used], "-") {
		return command, Result{}, at.stopped(words[used:], path)
	}
	prefix := strings.TrimSpace("cops " + command)
	if at.leaf != nil {
		tier, _ := r.tierOf(at.leaf.Key)
		d := helpData{Usage: prefix + " [NAME] [flags]", Tier: tier.String()}
		return command, Result{Data: d, Text: fmt.Sprintf("usage: %s\ntier: %s\n", d.Usage, d.Tier)}, nil
	}
	d := helpData{Usage: prefix + " <command>", Commands: slices.Clone(at.order)}
	return command, Result{Data: d, Text: fmt.Sprintf("usage: %s\n\ncommands:\n  %s\n", d.Usage, strings.Join(d.Commands, "\n  "))}, nil
}

func tierName(k Key) string {
	t, _ := TierOf(k)
	return t.String()
}
