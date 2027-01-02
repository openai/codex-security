export const exampleBoard = `name: Patch experiments
prompt: |
  Use Markdown for assignments and reports. Put any reusable code in attached files.
  Keep independent rollouts separate. Cite the input or experiment that supports each finding.
stages:
  - name: Plan
    prompt: |
      Read the ticket. Prepare two tickets in Experiment to try independent solutions to the
      same problem. Give each the evidence it needs from this ticket. Finish this ticket to
      Synthesis with both experiments as dependencies.
  - name: Experiment
    prompt: |
      Solve the assigned problem. Show how you checked the result. Write a Markdown
      report and finish to Done with any files needed to repeat the experiment.
    verifier: |
      Accept a proposed experiment if its assignment states the problem and gives a
      reproducible way to evaluate the solution. On rejection, identify the missing detail.
  - name: Synthesis
    prompt: |
      Read both closed dependency reports and files. Compare their evidence, record your
      conclusion in the report, and finish to Done.
  - name: Done
    final: true
`;
export const exampleTask = `# Compare two search implementations

An integer list is sorted in ascending order. Find the index of the first occurrence of a target, or return -1 if the target is absent. Compare two independently written implementations.

Test each implementation with an empty list, a missing value, a value appearing once, and repeated values at either end. Include the test cases and results in each report.
`;
export const quickstart = `# Start a shared board

Download kanban.cjs and its checksum from your organization's /setup/ page.
Save the example workflow and assignment as board.yaml and task.md.

## Create the board on your authoring machine

Set KANBAN_URL to the employee API URL supplied by your operator and configure
your employee authentication. Check your identity, then save the workflow.

    node kanban.cjs whoami
    node kanban.cjs board-save --file board.yaml

Use the returned board ID to create the first ticket and issue a worker credential.

    node kanban.cjs create --board BOARD_ID --stage Plan --title "Compare searches" --assignment task.md
    node kanban.cjs worker-grant --board BOARD_ID --out worker.json

## Start workers

Copy kanban.cjs and worker.json to your Linux worker. Keep the credential file
private. Use Node.js 22.13+ on the 22.x line, 24.x, or 26.x, an authenticated
Codex CLI, tini, and flock. Public boards need no root filesystem image.

    node kanban.cjs worker --credential-file worker.json --slots 2

Open /boards/BOARD_ID to see the two experiments and their comparison.
For confidential stages, configure an isolated worker as described in the
Agent Kanban guide shipped with Codex Security.
`;
