import childProcess from "node:child_process";

const responses = JSON.parse(process.env.RESPONSES);
childProcess.spawnSync = (program, [api, include, endpoint]) => {
  if (
    program !== "gh" ||
    api !== "api" ||
    include !== "--include" ||
    !Object.hasOwn(responses, endpoint)
  )
    throw new Error(
      `Unexpected command: ${program} ${api} ${include} ${endpoint}`,
    );
  const body = responses[endpoint];
  if (!body || process.env.LOOKUP_FAILURE) {
    return {
      status: 1,
      stdout:
        process.env.LOOKUP_FAILURE ||
        'HTTP/2.0 404 Not Found\r\n\r\n{"status":"404"}',
      stderr: "gh: lookup refused\n",
    };
  }
  return {
    status: 0,
    stdout: "HTTP/2.0 200 OK\r\n\r\n" + JSON.stringify(body),
  };
};
