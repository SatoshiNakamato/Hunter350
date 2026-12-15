# Hunter350 self-maintenance

For the current autonomous maintenance design, setup, provider configuration, permissions, and file-deletion safeguards, see [docs/SELF_MAINTENANCE.md](docs/SELF_MAINTENANCE.md).

The maintenance workflow is defined in .github/workflows/hunter350-self-maintenance.yml. It uses the repository's configured supported AI provider, validates proposed changes before publishing a pull request, and never merges changes or submits HackerOne reports automatically.

Keep this file as a short entry point so there is one authoritative maintenance guide rather than conflicting setup instructions in multiple places.
