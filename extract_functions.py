import subprocess
import json
import re


def extract_with_ghidra(binary_path, output_json):
    """Extract functions using Ghidra in headless mode."""
    ghidra_script = """
    import ghidra.program.model.pcode.*;
    import ghidra.program.model.address.*;

    functions = currentProgram.getFunctionManager().getFunctions(True);
    result = [];

    for func in functions:
        asm_lines = [];
        listing = currentProgram.getListing();
        instr_iter = listing.getInstructions(func.getBody(), True);

        while instr_iter.hasNext():
            instr = instr_iter.next();
            asm_lines.append(instr.toString());

        result.append({
            "name": func.getName(),
            "entry": str(func.getEntryPoint()),
            "size": func.getBody().getNumAddresses(),
            "asm": asm_lines,
            "arch": currentProgram.getLanguage().getLanguageID()
        });

    print(json.dumps(result, indent=2));
    """

    with open("ghidra_extract.py", "w") as f:
        f.write(ghidra_script)

    cmd = [
        "/path/to/ghidra/support/analyzeHeadless",  # <-- Change this to your Ghidra path
        "/tmp/ghidra_projects", "project",
        "-import", binary_path,
        "-script", "ghidra_extract.py",
        "-deleteProject"
    ]

    result = subprocess.run(cmd, capture_output=True, text=True)
    return json.loads(result.stdout)


if __name__ == "__main__":
    functions = extract_with_ghidra("firmware.bin", "functions.json")
    print(f"Extracted {len(functions)} functions")
