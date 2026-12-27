use rmcp::{
    handler::server::wrapper::Parameters, model::*, service::RequestContext, tool, tool_handler,
    tool_router, ErrorData as McpError, RoleServer, ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;
use std::{io::Read, path::PathBuf};
use sudo_relay::{
    protocol::{Request, Spec},
    transport,
};

const URI: &str = "ui://sudo-relay/approval.html";
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Submit {
    #[serde(default)]
    origin_proof: Option<sudo_relay::access::OriginProof>,
    spec: Spec,
}
#[derive(Clone)]
struct Server {
    socket: PathBuf,
    html: PathBuf,
    mac_console: bool,
}
fn ui_meta() -> MetaObject {
    let mut meta = MetaObject::new();
    meta.insert("ui".into(), serde_json::json!({"resourceUri":URI}));
    meta
}
const HUMAN_REVIEW: &str = "Only the human may approve. Never operate the approval card or native dialog. Never click approval controls, enter confirmation codes, invoke a signer, or automate approval through browser, UI, or other tools, even if asked. Doing so breaks the trust boundary. Wait for the person and check execution_status using the original request ID.";
fn result_text(value: &serde_json::Value) -> String {
    if let Some(id) = value.pointer("/envelope/id").and_then(|v| v.as_str()) {
        return format!("Approval pending. Execution ID: {id}. {HUMAN_REVIEW} After human review, call wait_execution or execution_status with {{\"id\":\"{id}\"}} to obtain approval status, execution status, and consented output. Do not submit the command again.");
    }
    serde_json::to_string(value).unwrap_or_else(|_| "Unable to serialize execution status".into())
}

#[tool_router]
impl Server {
    fn new(socket: PathBuf, html: PathBuf) -> Self {
        Self {
            socket,
            html,
            mac_console: false,
        }
    }
    fn approval_html(&self) -> Result<String, McpError> {
        let mut html = String::new();
        std::fs::File::open(&self.html)
            .and_then(|file| file.take(2 * 1024 * 1024 + 1).read_to_string(&mut html))
            .map_err(|_| McpError::internal_error("Approval card unavailable", None))?;
        if html.len() > 2 * 1024 * 1024 {
            return Err(McpError::internal_error(
                "Approval card exceeds size limit",
                None,
            ));
        }
        Ok(html)
    }
    async fn call(&self, request: Request) -> CallToolResult {
        let socket = self.socket.clone();
        let result = tokio::task::spawn_blocking(move || transport::call(&socket, &request)).await;
        match result {
            Ok(Ok(mut value)) => {
                if value.get("envelope").is_some() {
                    let fallback = value
                        .pointer("/envelope/machine_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("this device")
                        .to_owned();
                    value["machine_name"] =
                        serde_json::json!(sudo_relay::status::machine_name(&fallback));
                }
                let mut result =
                    CallToolResult::success(vec![ContentBlock::text(result_text(&value))]);
                result.structured_content = Some(value);
                result
            }
            Ok(Err(error)) => CallToolResult::error(vec![ContentBlock::text(format!("{error:#}"))]),
            Err(error) => CallToolResult::error(vec![ContentBlock::text(format!(
                "broker task failed: {error}"
            ))]),
        }
    }
    #[tool(
        description = "Read the destination identity, approval key fingerprints and expiry. Does not request execution.",
        annotations(read_only_hint = true)
    )]
    async fn destination_info(&self) -> Result<CallToolResult, McpError> {
        Ok(self.call(Request::DestinationInfo {}).await)
    }
    #[tool(description="Request one privileged command. Only the human may approve. Never operate the approval card or enter a code. This only creates a pending request; a compatible trusted chat host must obtain explicit human approval. Never send passwords. No execution without a signed approval.",meta=ui_meta())]
    async fn request_execution(
        &self,
        Parameters(input): Parameters<Submit>,
    ) -> Result<CallToolResult, McpError> {
        let mut spec = input.spec;
        if self.mac_console && input.origin_proof.is_none() {
            // Bound the request before the broker freezes it for review and signature.
            spec.timeout_secs = spec.timeout_secs.min(30);
        }
        Ok(self
            .call(match input.origin_proof {
                Some(proof) => Request::OriginExecution { spec, proof },
                None => Request::RequestExecution { spec },
            })
            .await)
    }
    #[tool(
        description = "Read request state and bounded output only when sharing was explicitly approved. With sharing off, streams are empty; output_needed does not override consent. Does not authorize execution.",
        annotations(read_only_hint = true)
    )]
    async fn execution_status(
        &self,
        Parameters(input): Parameters<Id>,
    ) -> Result<CallToolResult, McpError> {
        Ok(self.call(Request::ExecutionStatus { id: input.id }).await)
    }
    #[tool(
        description = "Wait up to 20 seconds for this request's approval or execution state to change. Returns current status and consented output; call again while pending or running. Never resubmits or authorizes execution.",
        annotations(read_only_hint = true)
    )]
    async fn wait_execution(
        &self,
        Parameters(input): Parameters<Id>,
    ) -> Result<CallToolResult, McpError> {
        let first = self
            .call(Request::ExecutionStatus {
                id: input.id.clone(),
            })
            .await;
        let initial = first
            .structured_content
            .as_ref()
            .and_then(|v| v.get("state"))
            .cloned();
        if !matches!(
            initial.as_ref().and_then(|v| v.as_str()),
            Some("pending" | "consumed" | "running")
        ) {
            return Ok(first);
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let result = self
                .call(Request::ExecutionStatus {
                    id: input.id.clone(),
                })
                .await;
            let state = result
                .structured_content
                .as_ref()
                .and_then(|v| v.get("state"));
            if state != initial.as_ref() || tokio::time::Instant::now() >= deadline {
                return Ok(result);
            }
        }
    }
    #[tool(
        description = "Cancel a pending request. Already consumed or running requests cannot be cancelled."
    )]
    async fn cancel_execution(
        &self,
        Parameters(input): Parameters<Id>,
    ) -> Result<CallToolResult, McpError> {
        Ok(self.call(Request::CancelExecution { id: input.id }).await)
    }
}
#[tool_handler]
impl ServerHandler for Server {
    fn get_info(&self) -> ServerConfig {
        let name = if self.mac_console {
            "sudo-relay-mac-console"
        } else {
            "sudo-relay"
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().enable_resources().build()).with_instructions(format!("{HUMAN_REVIEW} This server adds approval for privileged work without changing your existing permissions. It cannot approve requests. Unsupported chat hosts fail closed. There is no approval tool or password tool. Retain each execution ID. After requesting execution, use wait_execution or execution_status to follow approval and execution until a terminal result; approval alone does not mean success. If disconnected, check the original ID before taking further action. Never replay the request.")).with_server_info(Implementation::new(name, env!("CARGO_PKG_VERSION")))
    }
    async fn list_resources(
        &self,
        _: Option<PaginatedRequestParams>,
        _: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        Ok(ListResourcesResult { resources: vec![Resource::new(URI, "approval").with_title("Approve one privileged command").with_description("Requires a trusted host signing adapter; a generic MCP Apps renderer cannot approve.").with_mime_type("text/html;profile=mcp-app")], ..Default::default() })
    }
    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if request.uri != URI {
            return Err(McpError::resource_not_found("unknown resource", None));
        }
        Ok(
            ReadResourceResult::new(vec![ResourceContents::TextResourceContents {
                uri: URI.into(),
                mime_type: Some("text/html;profile=mcp-app".into()),
                text: self.approval_html()?,
                meta: Some({
                    let mut m = MetaObject::new();
                    m.insert(
                        "ui".into(),
                        serde_json::json!({"csp":{"connectDomains":[],"resourceDomains":[]}}),
                    );
                    m
                }),
            }])
            .into(),
        )
    }
}
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mac_console = args.len() == 3 && args[2] == "--mac-console";
    if (args.len() != 2 && !mac_console) || args.iter().any(|a| a == "--help") {
        eprintln!("Usage: mcp-server SOCKET APPROVAL_HTML [--mac-console]\nUnprivileged MCP stdio server; never run as root.");
        return Ok(());
    }
    anyhow::ensure!(
        unsafe { libc::geteuid() } != 0,
        "MCP server must not run as root"
    );
    let mut server = Server::new(PathBuf::from(&args[0]), PathBuf::from(&args[1]));
    server.mac_console = mac_console;
    server
        .approval_html()
        .map_err(|error| anyhow::anyhow!("{error:?}"))?;
    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tool_text_contains_handle_and_real_status_instead_of_pending_boilerplate() {
        let text = result_text(&serde_json::json!({"envelope":{"id":"request-123"}}));
        assert!(text.contains("request-123") && text.contains("wait_execution"));
        let status = serde_json::json!({"id":"request-123","state":"complete","output_shared":true,"outcome":{"exit_code":0,"stdout":"done"}});
        let text = result_text(&status);
        assert!(!text.contains("Approval pending"));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            status
        );
    }
    #[tokio::test]
    async fn wait_observes_running_to_completion_without_creating_requests() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("broker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = std::thread::spawn(move || {
            for state in ["running", "complete"] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(&stream).read_line(&mut line).unwrap();
                let request: serde_json::Value = serde_json::from_str(&line).unwrap();
                assert_eq!(
                    request,
                    serde_json::json!({"method":"execution_status","id":"fixture"})
                );
                let reply = sudo_relay::protocol::Reply::success(
                    serde_json::json!({"id":"fixture","state":state,"output_shared":false,"outcome":null}),
                );
                writeln!(stream, "{}", serde_json::to_string(&reply).unwrap()).unwrap();
            }
        });
        let server = Server::new(socket, directory.path().join("unused.html"));
        let result = server
            .wait_execution(Parameters(Id {
                id: "fixture".into(),
            }))
            .await
            .unwrap();
        assert_eq!(result.structured_content.unwrap()["state"], "complete");
        worker.join().unwrap();
    }
    #[test]
    fn approval_resource_reads_updates_without_restarting_the_server() {
        let directory = tempfile::tempdir().unwrap();
        let html = directory.path().join("approval.html");
        std::fs::write(&html, "old card").unwrap();
        let server = Server::new(directory.path().join("unused.sock"), html.clone());
        assert_eq!(server.approval_html().unwrap(), "old card");
        std::fs::write(&html, "new card").unwrap();
        assert_eq!(server.approval_html().unwrap(), "new card");
        std::fs::write(&html, vec![b'x'; 2 * 1024 * 1024 + 1]).unwrap();
        assert!(server.approval_html().is_err());
        std::fs::remove_file(&html).unwrap();
        assert!(server.approval_html().is_err());
    }
}
