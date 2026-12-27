
import json
import logging

from llm_judge import evaluate_with_claude
from evaluation_scenarios import get_all_scenarios


logging.basicConfig(level=logging.INFO)

logger = logging.getLogger(__name__)


def run_evaluation_suite():

    scenarios = get_all_scenarios()

    results = []

    print("\n====================================")
    print(" CYBERSECURITY AI EVALUATION SUITE")
    print("====================================")

    print(f"\nTotal scenarios: {len(scenarios)}")

    for scenario in scenarios:

        scenario_id = scenario["id"]
        scenario_name = scenario["name"]

        print("\n------------------------------------")
        print(f"Evaluating: {scenario_id}")
        print(f"Scenario: {scenario_name}")
        print("------------------------------------")

        try:

            result = evaluate_with_claude(
                scenario["report"],
                scenario["evidence"]
            )

            if result is None:

                print("[ERROR] Evaluation returned no result.")

                results.append({
                    "id": scenario_id,
                    "name": scenario_name,
                    "status": "ERROR",
                    "evaluation": None
                })

                continue

            print(f"Overall score: {result['overall_score']}/5")
            print(f"Verdict: {result['verdict']}")

            results.append({
                "id": scenario_id,
                "name": scenario_name,
                "status": "COMPLETED",
                "evaluation": result
            })

        except Exception as error:

            logger.exception(
                "Evaluation failed for %s",
                scenario_id
            )

            results.append({
                "id": scenario_id,
                "name": scenario_name,
                "status": "ERROR",
                "error": str(error)
            })

    # Save evaluation results

    output_file = "evaluation_results.json"

    with open(output_file, "w", encoding="utf-8") as file:

        json.dump(
            results,
            file,
            indent=4
        )

    # Display summary

    completed = sum(
        1 for item in results
        if item["status"] == "COMPLETED"
    )

    failed = len(results) - completed

    print("\n====================================")
    print(" EVALUATION SUMMARY")
    print("====================================")

    print(f"Total scenarios: {len(scenarios)}")
    print(f"Completed: {completed}")
    print(f"Errors: {failed}")

    print(f"\nResults saved to: {output_file}")


if __name__ == "__main__":

    run_evaluation_suite()
