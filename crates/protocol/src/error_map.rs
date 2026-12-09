//! `protocol::error_map` — the MCP/REST adapter's `ErrorCode` mapping (§52.1: "MCP/REST adapter 负责映射，Domain 不产生 HTTP
//!   status").
//! Depends-on: crates=[humaux-domain]; services=[];
//!   env=[]; modules=[domain::error]
//! Called-by: [protocol::mcp, tests, gateway::artifact]
//! Invariants: []
//! Spec: §52.1; §52.4

use humaux_domain::error::ErrorCode;

pub type HttpStatus = u16;

/// MCP uses JSON-RPC errors before dispatch and `isError: true` for tool failures (§52.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpError {
    Protocol {
        /// JSON-RPC reserves `-32000..=-32099` for server errors and `-32602` for invalid params (§52.1).
        json_rpc_code: i32,
    },
    ToolError {
        /// Tool failures expose the stable domain code in structured content (§52.1).
        code: &'static str,
    },
}

#[derive(Debug, Clone, Copy)]
pub struct ErrorMapping {
    pub error_code: ErrorCode,
    pub http_status: HttpStatus,
    pub mcp_error: McpError,
}

const fn protocol(json_rpc_code: i32) -> McpError {
    McpError::Protocol { json_rpc_code }
}

const fn tool_error(code: ErrorCode) -> McpError {
    McpError::ToolError {
        code: code.as_str(),
    }
}

pub const fn lookup(code: ErrorCode) -> ErrorMapping {
    let http_status: HttpStatus;
    let mcp_error: McpError;
    match code {
        ErrorCode::InvalidInput => {
            http_status = 400;
            mcp_error = protocol(-32602);
        }
        ErrorCode::NotFound => {
            http_status = 404;
            mcp_error = tool_error(ErrorCode::NotFound);
        }
        ErrorCode::Unauthorized => {
            http_status = 401;
            mcp_error = protocol(-32001);
        }
        ErrorCode::Forbidden => {
            http_status = 403;
            mcp_error = protocol(-32002);
        }
        // §7488: scope 不属于本次请求的 tenant.
        ErrorCode::TenantBoundary => {
            http_status = 403;
            mcp_error = protocol(-32003);
        }
        // §11.3 / §2852: known-pending on a missing/invalid BYOK credential, not a hard failure.
        ErrorCode::WaitingKey => {
            http_status = 409;
            mcp_error = tool_error(ErrorCode::WaitingKey);
        }
        // §72.3 maps abuse limiting to 429 here because the gateway emits §67.2's 503 + Retry-After for queue admission (ADR-0065 D-C).
        ErrorCode::RateLimited => {
            http_status = 429;
            mcp_error = protocol(-32004);
        }
        ErrorCode::QuotaExhausted => {
            http_status = 429;
            mcp_error = protocol(-32005);
        }
        ErrorCode::EntitlementRequired => {
            http_status = 402;
            mcp_error = protocol(-32006);
        }
        ErrorCode::CostBudgetExceeded => {
            http_status = 402;
            mcp_error = protocol(-32007);
        }
        ErrorCode::ProviderRateLimited => {
            http_status = 429;
            mcp_error = tool_error(ErrorCode::ProviderRateLimited);
        }
        ErrorCode::ProviderTransient => {
            http_status = 503;
            mcp_error = tool_error(ErrorCode::ProviderTransient);
        }
        ErrorCode::ProviderPermanent => {
            http_status = 502;
            mcp_error = tool_error(ErrorCode::ProviderPermanent);
        }
        ErrorCode::DependencyUnavailable => {
            http_status = 503;
            mcp_error = tool_error(ErrorCode::DependencyUnavailable);
        }
        // §52.2: terminal only for a required read-your-write result.
        ErrorCode::ProjectionLag => {
            http_status = 409;
            mcp_error = tool_error(ErrorCode::ProjectionLag);
        }
        // §52.2: terminal only for a required completeness class.
        ErrorCode::CannotEstablishCompleteness => {
            http_status = 503;
            mcp_error = tool_error(ErrorCode::CannotEstablishCompleteness);
        }
        ErrorCode::Conflict => {
            http_status = 409;
            mcp_error = tool_error(ErrorCode::Conflict);
        }
        ErrorCode::Internal => {
            http_status = 500;
            mcp_error = tool_error(ErrorCode::Internal);
        }
    }
    ErrorMapping {
        error_code: code,
        http_status,
        mcp_error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// G52-2: the spec table row count is the one count maintained outside the exhaustive Rust match.
    #[test]
    fn g52_2_three_way_count() {
        assert_eq!(ErrorCode::ALL.len(), 18);
    }

    #[test]
    fn mapping_is_total_and_injective_over_error_code() {
        for code in ErrorCode::ALL {
            assert_eq!(lookup(code).error_code, code);
        }
    }

    #[test]
    fn every_http_status_is_a_client_or_server_error_code() {
        for code in ErrorCode::ALL {
            let row = lookup(code);
            assert!(
                (400..600).contains(&row.http_status),
                "{}: {} is not a 4xx/5xx status",
                code,
                row.http_status
            );
        }
    }

    #[test]
    fn lookup_round_trips_every_variant() {
        for code in ErrorCode::ALL {
            assert_eq!(lookup(code).error_code, code);
        }
    }
}
