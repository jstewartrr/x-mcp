"""
X API MCP Server for Sovereign Mind v1.0.0
==========================================
HTTP JSON transport for X (Twitter) API v2 integration.
Provides timeline access, tweet search, user lookup, and posting capabilities.
"""

import os
import json
import httpx
from flask import Flask, request, jsonify
import logging
from datetime import datetime, timedelta
import hashlib
import hmac
import base64
import time
import urllib.parse

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# =============================================================================
# CONFIGURATION
# =============================================================================

# X API v2 credentials
X_API_KEY = os.environ.get("X_API_KEY", "")
X_API_SECRET = os.environ.get("X_API_SECRET", "")
X_BEARER_TOKEN = os.environ.get("X_BEARER_TOKEN", "")
X_ACCESS_TOKEN = os.environ.get("X_ACCESS_TOKEN", "")
X_ACCESS_TOKEN_SECRET = os.environ.get("X_ACCESS_TOKEN_SECRET", "")

X_API_BASE = "https://api.x.com/2"

# =============================================================================
# OAUTH 1.0a SIGNATURE GENERATION
# =============================================================================

def generate_oauth_signature(method, url, params, consumer_secret, token_secret):
    """Generate OAuth 1.0a signature for user-context requests"""
    # Sort and encode parameters
    sorted_params = sorted(params.items())
    param_string = "&".join([f"{urllib.parse.quote(str(k), safe='')}"
                            f"={urllib.parse.quote(str(v), safe='')}" 
                            for k, v in sorted_params])
    
    # Create signature base string
    base_string = "&".join([
        method.upper(),
        urllib.parse.quote(url, safe=''),
        urllib.parse.quote(param_string, safe='')
    ])
    
    # Create signing key
    signing_key = f"{urllib.parse.quote(consumer_secret, safe='')}&{urllib.parse.quote(token_secret, safe='')}"
    
    # Generate signature
    signature = hmac.new(
        signing_key.encode('utf-8'),
        base_string.encode('utf-8'),
        hashlib.sha1
    )
    
    return base64.b64encode(signature.digest()).decode('utf-8')

def get_oauth_header(method, url, extra_params=None):
    """Generate OAuth 1.0a Authorization header"""
    oauth_params = {
        "oauth_consumer_key": X_API_KEY,
        "oauth_nonce": base64.b64encode(os.urandom(32)).decode('utf-8').replace('=', '').replace('+', '').replace('/', ''),
        "oauth_signature_method": "HMAC-SHA1",
        "oauth_timestamp": str(int(time.time())),
        "oauth_token": X_ACCESS_TOKEN,
        "oauth_version": "1.0"
    }
    
    # Combine with extra params for signature
    all_params = {**oauth_params}
    if extra_params:
        all_params.update(extra_params)
    
    # Generate signature
    signature = generate_oauth_signature(
        method, url, all_params,
        X_API_SECRET, X_ACCESS_TOKEN_SECRET
    )
    oauth_params["oauth_signature"] = signature
    
    # Build header
    header_parts = [f'{k}="{urllib.parse.quote(str(v), safe="")}"' 
                   for k, v in sorted(oauth_params.items())]
    return f'OAuth {", ".join(header_parts)}'

# =============================================================================
# API HELPER FUNCTIONS
# =============================================================================

def make_bearer_request(endpoint, params=None):
    """Make app-only request with Bearer token"""
    if not X_BEARER_TOKEN:
        return {"error": "X_BEARER_TOKEN not configured"}
    
    headers = {
        "Authorization": f"Bearer {X_BEARER_TOKEN}",
        "Content-Type": "application/json"
    }
    
    try:
        with httpx.Client(timeout=30.0) as client:
            response = client.get(
                f"{X_API_BASE}{endpoint}",
                headers=headers,
                params=params
            )
            
            if response.status_code == 200:
                return {"success": True, "data": response.json()}
            else:
                return {"error": f"API error {response.status_code}: {response.text}"}
    except Exception as e:
        return {"error": str(e)}

def make_user_request(method, endpoint, params=None, json_body=None):
    """Make user-context request with OAuth 1.0a"""
    if not all([X_API_KEY, X_API_SECRET, X_ACCESS_TOKEN, X_ACCESS_TOKEN_SECRET]):
        return {"error": "User context credentials not fully configured"}
    
    url = f"{X_API_BASE}{endpoint}"
    
    try:
        auth_header = get_oauth_header(method, url, params if method == "GET" else None)
        headers = {
            "Authorization": auth_header,
            "Content-Type": "application/json"
        }
        
        with httpx.Client(timeout=30.0) as client:
            if method == "GET":
                response = client.get(url, headers=headers, params=params)
            elif method == "POST":
                response = client.post(url, headers=headers, json=json_body)
            elif method == "DELETE":
                response = client.delete(url, headers=headers)
            else:
                return {"error": f"Unsupported method: {method}"}
            
            if response.status_code in [200, 201]:
                return {"success": True, "data": response.json()}
            else:
                return {"error": f"API error {response.status_code}: {response.text}"}
    except Exception as e:
        return {"error": str(e)}

# =============================================================================
# TOOL DEFINITIONS
# =============================================================================

TOOLS = [
    {
        "name": "x_get_me",
        "description": "Get authenticated user's profile information (jstewartrr)",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "required": []
        }
    },
    {
        "name": "x_get_user",
        "description": "Look up a user by username",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Twitter/X username (without @)"}
            },
            "required": ["username"]
        }
    },
    {
        "name": "x_get_timeline",
        "description": "Get authenticated user's home timeline (recent tweets from followed accounts)",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_results": {"type": "integer", "description": "Number of tweets (10-100)", "default": 20}
            },
            "required": []
        }
    },
    {
        "name": "x_get_my_tweets",
        "description": "Get authenticated user's own tweets",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_results": {"type": "integer", "description": "Number of tweets (5-100)", "default": 10}
            },
            "required": []
        }
    },
    {
        "name": "x_get_mentions",
        "description": "Get tweets mentioning the authenticated user",
        "inputSchema": {
            "type": "object",
            "properties": {
                "max_results": {"type": "integer", "description": "Number of tweets (10-100)", "default": 20}
            },
            "required": []
        }
    },
    {
        "name": "x_search_tweets",
        "description": "Search recent tweets (last 7 days) by keyword or phrase",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query (supports operators like from:, to:, #hashtag)"},
                "max_results": {"type": "integer", "description": "Number of tweets (10-100)", "default": 20}
            },
            "required": ["query"]
        }
    },
    {
        "name": "x_get_trends",
        "description": "Get trending topics for a location",
        "inputSchema": {
            "type": "object",
            "properties": {
                "woeid": {"type": "integer", "description": "Where On Earth ID (1 for worldwide, 23424977 for US)", "default": 1}
            },
            "required": []
        }
    },
    {
        "name": "x_post_tweet",
        "description": "Post a new tweet from authenticated account",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Tweet text (max 280 characters)"},
                "reply_to": {"type": "string", "description": "Tweet ID to reply to (optional)"}
            },
            "required": ["text"]
        }
    },
    {
        "name": "x_like_tweet",
        "description": "Like a tweet",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tweet_id": {"type": "string", "description": "ID of tweet to like"}
            },
            "required": ["tweet_id"]
        }
    },
    {
        "name": "x_retweet",
        "description": "Retweet a tweet",
        "inputSchema": {
            "type": "object",
            "properties": {
                "tweet_id": {"type": "string", "description": "ID of tweet to retweet"}
            },
            "required": ["tweet_id"]
        }
    },
    {
        "name": "x_get_user_tweets",
        "description": "Get recent tweets from a specific user",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Twitter/X username (without @)"},
                "max_results": {"type": "integer", "description": "Number of tweets (5-100)", "default": 10}
            },
            "required": ["username"]
        }
    },
    {
        "name": "x_get_followers",
        "description": "Get list of followers for a user",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Twitter/X username (without @)"},
                "max_results": {"type": "integer", "description": "Number of followers (1-1000)", "default": 100}
            },
            "required": ["username"]
        }
    },
    {
        "name": "x_get_following",
        "description": "Get list of accounts a user follows",
        "inputSchema": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Twitter/X username (without @)"},
                "max_results": {"type": "integer", "description": "Number of accounts (1-1000)", "default": 100}
            },
            "required": ["username"]
        }
    }
]

# =============================================================================
# TOOL HANDLERS
# =============================================================================

def handle_tool_call(name, arguments):
    """Execute a tool call"""
    
    tweet_fields = "created_at,public_metrics,author_id,conversation_id"
    user_fields = "created_at,description,public_metrics,verified,profile_image_url"
    expansions = "author_id"
    
    if name == "x_get_me":
        result = make_user_request("GET", "/users/me", {
            "user.fields": user_fields
        })
        
    elif name == "x_get_user":
        username = arguments.get("username", "").replace("@", "")
        result = make_bearer_request(f"/users/by/username/{username}", {
            "user.fields": user_fields
        })
        
    elif name == "x_get_timeline":
        # First get user ID
        me_result = make_user_request("GET", "/users/me")
        if not me_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {me_result.get('error')}"}], "isError": True}
        
        user_id = me_result["data"]["data"]["id"]
        max_results = min(max(arguments.get("max_results", 20), 10), 100)
        
        result = make_user_request("GET", f"/users/{user_id}/reverse_chronological_timeline", {
            "max_results": max_results,
            "tweet.fields": tweet_fields,
            "expansions": expansions,
            "user.fields": "username,name"
        })
        
    elif name == "x_get_my_tweets":
        me_result = make_user_request("GET", "/users/me")
        if not me_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {me_result.get('error')}"}], "isError": True}
        
        user_id = me_result["data"]["data"]["id"]
        max_results = min(max(arguments.get("max_results", 10), 5), 100)
        
        result = make_user_request("GET", f"/users/{user_id}/tweets", {
            "max_results": max_results,
            "tweet.fields": tweet_fields
        })
        
    elif name == "x_get_mentions":
        me_result = make_user_request("GET", "/users/me")
        if not me_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {me_result.get('error')}"}], "isError": True}
        
        user_id = me_result["data"]["data"]["id"]
        max_results = min(max(arguments.get("max_results", 20), 10), 100)
        
        result = make_user_request("GET", f"/users/{user_id}/mentions", {
            "max_results": max_results,
            "tweet.fields": tweet_fields,
            "expansions": expansions,
            "user.fields": "username,name"
        })
        
    elif name == "x_search_tweets":
        query = arguments.get("query", "")
        max_results = min(max(arguments.get("max_results", 20), 10), 100)
        
        result = make_bearer_request("/tweets/search/recent", {
            "query": query,
            "max_results": max_results,
            "tweet.fields": tweet_fields,
            "expansions": expansions,
            "user.fields": "username,name"
        })
        
    elif name == "x_get_trends":
        # Note: Trends endpoint requires v1.1 API, using place trends
        woeid = arguments.get("woeid", 1)
        # This would need v1.1 API - returning placeholder
        return {"content": [{"type": "text", "text": "Trends API requires X API v1.1 access. Consider using search with popular hashtags instead."}]}
        
    elif name == "x_post_tweet":
        text = arguments.get("text", "")
        if len(text) > 280:
            return {"content": [{"type": "text", "text": "Error: Tweet exceeds 280 characters"}], "isError": True}
        
        body = {"text": text}
        reply_to = arguments.get("reply_to")
        if reply_to:
            body["reply"] = {"in_reply_to_tweet_id": reply_to}
        
        result = make_user_request("POST", "/tweets", json_body=body)
        
    elif name == "x_like_tweet":
        me_result = make_user_request("GET", "/users/me")
        if not me_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {me_result.get('error')}"}], "isError": True}
        
        user_id = me_result["data"]["data"]["id"]
        tweet_id = arguments.get("tweet_id", "")
        
        result = make_user_request("POST", f"/users/{user_id}/likes", json_body={"tweet_id": tweet_id})
        
    elif name == "x_retweet":
        me_result = make_user_request("GET", "/users/me")
        if not me_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {me_result.get('error')}"}], "isError": True}
        
        user_id = me_result["data"]["data"]["id"]
        tweet_id = arguments.get("tweet_id", "")
        
        result = make_user_request("POST", f"/users/{user_id}/retweets", json_body={"tweet_id": tweet_id})
        
    elif name == "x_get_user_tweets":
        username = arguments.get("username", "").replace("@", "")
        max_results = min(max(arguments.get("max_results", 10), 5), 100)
        
        # First get user ID
        user_result = make_bearer_request(f"/users/by/username/{username}")
        if not user_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {user_result.get('error')}"}], "isError": True}
        
        user_id = user_result["data"]["data"]["id"]
        result = make_bearer_request(f"/users/{user_id}/tweets", {
            "max_results": max_results,
            "tweet.fields": tweet_fields
        })
        
    elif name == "x_get_followers":
        username = arguments.get("username", "").replace("@", "")
        max_results = min(max(arguments.get("max_results", 100), 1), 1000)
        
        user_result = make_bearer_request(f"/users/by/username/{username}")
        if not user_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {user_result.get('error')}"}], "isError": True}
        
        user_id = user_result["data"]["data"]["id"]
        result = make_bearer_request(f"/users/{user_id}/followers", {
            "max_results": max_results,
            "user.fields": user_fields
        })
        
    elif name == "x_get_following":
        username = arguments.get("username", "").replace("@", "")
        max_results = min(max(arguments.get("max_results", 100), 1), 1000)
        
        user_result = make_bearer_request(f"/users/by/username/{username}")
        if not user_result.get("success"):
            return {"content": [{"type": "text", "text": f"Error: {user_result.get('error')}"}], "isError": True}
        
        user_id = user_result["data"]["data"]["id"]
        result = make_bearer_request(f"/users/{user_id}/following", {
            "max_results": max_results,
            "user.fields": user_fields
        })
        
    else:
        return {"content": [{"type": "text", "text": f"Unknown tool: {name}"}], "isError": True}
    
    # Format response
    if result.get("success"):
        return {"content": [{"type": "text", "text": json.dumps(result["data"], indent=2)}]}
    else:
        return {"content": [{"type": "text", "text": f"Error: {result.get('error')}"}], "isError": True}

# =============================================================================
# MCP PROTOCOL HANDLERS
# =============================================================================

def process_mcp_message(data):
    """Process MCP JSON-RPC message"""
    method = data.get("method", "")
    params = data.get("params", {})
    request_id = data.get("id", 1)
    
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "x-mcp", "version": "1.0.0"}
            }
        }
    
    elif method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"tools": TOOLS}
        }
    
    elif method == "tools/call":
        tool_name = params.get("name", "")
        arguments = params.get("arguments", {})
        result = handle_tool_call(tool_name, arguments)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}
    
    elif method == "notifications/initialized":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"}
    }

# =============================================================================
# FLASK ROUTES
# =============================================================================

@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "service": "x-mcp",
        "version": "1.0.0",
        "transport": "HTTP/JSON",
        "credentials_configured": {
            "bearer_token": bool(X_BEARER_TOKEN),
            "user_context": all([X_API_KEY, X_API_SECRET, X_ACCESS_TOKEN, X_ACCESS_TOKEN_SECRET])
        },
        "tools": len(TOOLS)
    })

@app.route("/mcp", methods=["POST"])
def mcp_handler():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}), 400
        
        response = process_mcp_message(data)
        return jsonify(response)
    except Exception as e:
        logger.error(f"MCP handler error: {e}")
        return jsonify({"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": str(e)}}), 500

# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    logger.info("X API MCP Server v1.0.0 starting...")
    port = int(os.environ.get("PORT", 8080))
    app.run(host="0.0.0.0", port=port, debug=False, threaded=True)
