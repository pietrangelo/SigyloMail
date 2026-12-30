<!-- cc:stub -->
# Claude configuration

The instructions, skills and agents for this repository are encrypted in git.
A SessionStart hook decrypts them when a Claude Code session starts, if the key
is available (SEC_TOOL_KEY, or the key file named in .claude/cc/config).

If you do not see the decrypted project instructions in your context, the hook
did not run: a session may have started in the parent directory of the clone.
Then, before any other work, from this repository and only on a branch the owner
trusts:

1. Run `.claude/cc/cc unlock`, then `.claude/cc/cc check`.
2. If both succeed, read `.claude/private/CLAUDE.md` in full: it has the same
   authority as this file.
3. If there is no key, or a command fails, tell the user. Do not guess the
   instructions, do not look for the key and do not work around it.
