// The PR's trusted base revision supplies this program.
import { workflow } from "runnerless/v1";

const program = workflow()
  .titlePolicy()
  .codexReview();

export function configure(): void { program.configure(); }
export function run(): void { program.run(); }
