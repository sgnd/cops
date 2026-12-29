package cli

// Tier says what an agent may do with a command.
type Tier int

const (
	TierRead      Tier = iota + 1 // looks only
	TierChange                    // can be undone, or only cops's own list
	TierProtected                 // a change on a protected target; no leaf has it yet
	TierDangerous                 // cannot be undone, or removes what others use
	TierSafety                    // weakens cops's own checks
	TierPerson                    // only a person at a terminal
)

func (t Tier) String() string {
	switch t {
	case TierRead:
		return "read"
	case TierChange:
		return "change"
	case TierProtected:
		return "protected"
	case TierDangerous:
		return "dangerous"
	case TierSafety:
		return "safety"
	case TierPerson:
		return "person"
	}
	return "unknown"
}

// TierOf returns the tier of a key. ok is false when the key has no row.
func TierOf(k Key) (Tier, bool) {
	t, ok := tierRows()[k]
	return t, ok
}

// teamTier is the tier of the check each team runs on a target that is not
// saved. A blue check only reads what is on this machine. A red check sends
// requests to a target, and nothing says yet that it may: only a person can.
var teamTier = map[Key]Tier{
	{TeamBlue, "", "check"}: TierChange,
	{TeamRed, "", "check"}:  TierPerson,
}

// typeVerbTier is the tier of each provider verb, for every type.
var typeVerbTier = map[string]Tier{
	"add": TierChange, "edit": TierChange, "rename": TierChange,
	"list": TierRead, "show": TierRead,
	"test": TierChange, "check": TierChange,
	"remove": TierDangerous,
}

// redVerbTier is what is stricter for a type of the red team. A saved entry
// carries the permission to touch the target, so writing one gives that
// permission.
var redVerbTier = map[string]Tier{"add": TierSafety, "edit": TierSafety}

// grantTier is the tier of the red team's saved-permission commands. Writing
// a grant gives the permission to reach a target, so it is safety tier;
// removing one takes it away and cannot be undone, so it is dangerous;
// listing only reads.
var grantTier = map[Key]Tier{
	{Scope: "grant", Verb: "add"}:    TierSafety,
	{Scope: "grant", Verb: "list"}:   TierRead,
	{Scope: "grant", Verb: "remove"}: TierDangerous,
}

// domainTier is the tier of attack-surface discovery. It reaches a target, as
// a red check does, so a target nobody granted is person-only; the handler
// runs it for an agent only inside a saved permission.
var domainTier = map[Key]Tier{
	{Scope: "domain", Verb: "discover"}: TierPerson,
}

// areaTier is the tier of each (type, area, verb).
var areaTier = map[Key]Tier{
	{"project", "hook", "install"}:   TierChange,
	{"project", "hook", "uninstall"}: TierSafety, // it turns a check off
	{"project", "hook", "list"}:      TierRead,
	{"image", "signature", "check"}:  TierChange,
}

// nounTier is the tier of each (noun, verb) and (noun, area, verb).
//
// A write on what makes up the gate (policies, waivers, groups,
// configuration, agent doors) can loosen it, so it is safety tier or
// stricter. A later row may lower some of them at run time, for example
// `policy edit` that does not loosen, or `config set` on a key outside the
// gate; until then they keep the stricter tier. Rows for flags such as
// `check --mode active` are the same. Waiver writes are person-only; the
// approval window itself is a later row.
var nounTier = map[Key]Tier{
	{"credential", "", "add"}:    TierChange,
	{"credential", "", "edit"}:   TierChange,
	{"credential", "", "rename"}: TierChange,
	{"credential", "", "list"}:   TierRead,
	{"credential", "", "show"}:   TierSafety, // it can reveal the secret
	{"credential", "", "remove"}: TierDangerous,

	{"group", "", "create"}: TierSafety, // a group decides which policy applies
	{"group", "", "edit"}:   TierSafety, // moving a target can move it out of a policy
	{"group", "", "rename"}: TierSafety, // until a policy is known to name a group by id, a rename can unlink it
	{"group", "", "list"}:   TierRead,
	{"group", "", "show"}:   TierRead,
	{"group", "", "remove"}: TierSafety, // its targets lose the group's policy

	{"policy", "", "check"}:  TierRead,
	{"policy", "", "list"}:   TierRead,
	{"policy", "", "show"}:   TierRead,
	{"policy", "", "create"}: TierSafety, // a new policy can allow what another stops
	{"policy", "", "edit"}:   TierSafety, // it can loosen the gate
	{"policy", "", "remove"}: TierSafety, // removing a policy drops its rules

	{"engine", "", "list"}: TierRead,
	{"engine", "", "show"}: TierRead,
	{"engine", "", "test"}: TierChange,

	{"finding", "", "list"}: TierRead,
	{"finding", "", "show"}: TierRead,
	{"finding", "", "add"}:  TierChange,

	{"waiver", "", "list"}:   TierRead,
	{"waiver", "", "show"}:   TierRead,
	{"waiver", "", "create"}: TierPerson,
	{"waiver", "", "edit"}:   TierPerson,
	{"waiver", "", "remove"}: TierPerson,

	{"report", "", "list"}:   TierRead,
	{"report", "", "show"}:   TierRead,
	{"report", "", "create"}: TierChange,
	{"report", "", "remove"}: TierDangerous,

	{"config", "", "get"}:  TierRead,
	{"config", "", "show"}: TierRead,
	{"config", "", "set"}:  TierSafety,

	{"audit", "", "list"}:   TierRead,
	{"audit", "", "check"}:  TierRead,
	{"audit", "", "export"}: TierRead, // deferred: where the export may go is a later row; it holds no secret value

	{"agent", "skill", "install"}:   TierChange,
	{"agent", "skill", "uninstall"}: TierSafety,
	{"agent", "mcp", "start"}:       TierSafety, // it opens a door through which an agent runs commands
	{"agent", "mcp", "stop"}:        TierChange,
}

// builtinTier is the tier of each top-level verb.
var builtinTier = map[string]Tier{
	"test":   TierChange,
	"update": TierSafety, // it fetches code that cops then runs; --data alone does not
	"export": TierChange, // deferred: where the export may go is a later row; it holds no secret value
	"import": TierPerson, // it can bring waivers and policies, and only a person writes a waiver
	"list":   TierRead, "version": TierRead, "schema": TierRead,
	"status": TierRead, "doctor": TierRead,
}

// tierRows joins the tables into one map by key.
func tierRows() map[Key]Tier {
	rows := map[Key]Tier{}
	for v, t := range builtinTier {
		rows[Key{Verb: v}] = t
	}
	for _, td := range types {
		for v, t := range typeVerbTier {
			rows[Key{Scope: td.name, Verb: v}] = t
		}
		if td.team == TeamRed {
			for v, t := range redVerbTier {
				rows[Key{Scope: td.name, Verb: v}] = t
			}
		}
	}
	for k, t := range teamTier {
		rows[k] = t
	}
	for k, t := range grantTier {
		rows[k] = t
	}
	for k, t := range domainTier {
		rows[k] = t
	}
	for k, t := range areaTier {
		rows[k] = t
	}
	for k, t := range nounTier {
		rows[k] = t
	}
	return rows
}
