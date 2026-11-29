import { defineRailway, github, project, service } from "railway/iac";
// This repository manages only its own resources in the environment. Other
// repositories export their own partial name.
// See https://docs.railway.com/infrastructure-as-code#multi-repo-projects
export const partial = "gatekeep";
export default defineRailway(() => {
  const gatekeep = service("gatekeep", {
    source: github("uday210/gatekeep", { branch: "main", checkSuites: false }),
    build: { buildEnvironment: "V3", builder: "DOCKERFILE", dockerfilePath: "Dockerfile" },
    healthcheck: "/healthz",
    healthcheckTimeout: 30,
    preDeploy: "node dist/scripts/migrate.js",
    replicas: { "us-west2": 1 },
  });

  return project("graceful-healing", {
    variables: { managed: false },
    resources: [gatekeep],
  });
});
