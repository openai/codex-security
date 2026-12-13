// Compare unsealed evidence before the finalizer compresses coverage to
// counts. Run Python against a copy so it cannot establish the native heads.
export const reference = `
import json, sys, tempfile, shutil
from pathlib import Path
from workbench.retained_coverage import merge_saved_results
info=json.load(sys.stdin)
with tempfile.TemporaryDirectory() as temp:
    root=Path(temp)/"scan"
    shutil.copytree(info["scanDir"],root)
    for worker in info["workers"]:
        for field in ("artifact_dir","prompt_path","result_manifest_path"):
            if worker[field]:
                worker[field]=str(root / Path(worker[field]).relative_to(info["scanDir"]))
    warnings=[]
    source=[]
    docs=merge_saved_results(root,info["scanId"],info["binding"],info["workers"],warnings,stopped=True,selected_model_source=source,reason="stop",scan_mode="deep",project_worker_coverage=True)
    assert not warnings,warnings
    assert docs[2]["deferred"].pop()["id"]=="scan-stopped"
    print(json.dumps({"documents":docs,"source":source} if info.get("modelSource") else docs))
`;
