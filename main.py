"""Optional local Foundry Responses host for allowlisted synthetic scenarios."""

from agent_framework import WorkflowBuilder, WorkflowContext, executor
from agent_framework_foundry_hosting import ResponsesHostServer, WorkflowTurn
from azure.ai.agentserver.responses import FileResponseStore
from backend.app.agent import interpret
from backend.app.analysis import assess
from backend.app.config import ROOT, MODE, data


@executor(id="MailGuardCase")
async def run_case(case_id: str, ctx: WorkflowContext[None, str]):
    if case_id not in data("evaluation/expected_results.json"):
        raise ValueError("Choose a listed case ID")
    report = assess((ROOT / "sample_emails" / (case_id + ".eml")).read_bytes(), True)
    if MODE == "foundry":
        report = await interpret(report)
    await ctx.yield_output(report.model_dump_json())


async def parse_case(request):
    value = await request.get_input_text()
    if value not in data("evaluation/expected_results.json"):
        raise ValueError("Expected a synthetic scenario ID")
    return WorkflowTurn(input=value)


def build_host():
    workflow = WorkflowBuilder(
        start_executor=run_case, output_from=[run_case], max_iterations=2
    ).build()
    return ResponsesHostServer(
        workflow=workflow,
        parse_response=parse_case,
        response_store=FileResponseStore(ROOT / ".local/responses"),
        configure_observability=None,
    )


if __name__ == "__main__":
    build_host().run(host="127.0.0.1", port=8088)
