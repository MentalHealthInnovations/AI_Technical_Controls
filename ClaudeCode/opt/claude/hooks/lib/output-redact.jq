# jq definitions for output-redact.sh, which includes this file.

# scanned lists the paths of the strings that hold a response's text, by kind of response.
#   A string (an MCP result, or the error text of a failed call): the string.
#   Any other MCP response: every string, except one held directly under "data" or
#     "blob". Those keys hold base64 in the MCP schema's image, audio and resource blocks.
#   Bash: stdout and stderr. Read: file.content of a text result. WebFetch: result.
# An empty string is left out, so every listed string has one line or more.
def scanned:
  (.tool_name // "") as $tool
  | .tool_response as $response
  | (if ($response | type) == "string" then [[]]
     elif ($tool | startswith("mcp__")) then
       [$response | paths(strings) | select(.[-1] != "data" and .[-1] != "blob")]
     elif $tool == "Bash" then [["stdout"], ["stderr"]]
     elif $tool == "Read" and ($response | type) == "object" and $response.type == "text" then
       [["file", "content"]]
     elif $tool == "WebFetch" then [["result"]]
     else []
     end)
  | map(select(. as $path | ($response | getpath($path)?) | type == "string" and . != ""));

# withheld is the response with its scanned text replaced by the notice. A Bash, Read or
# WebFetch response keeps its other fields. An MCP response becomes one text block, the
# form the hooks reference gives for an MCP replacement.
def withheld($notice):
  (.tool_name // "") as $tool
  | .tool_response as $response
  | if ($response | type) == "string" then $notice
    elif ($tool | startswith("mcp__")) then [{type: "text", text: $notice}]
    else reduce scanned[] as $path ($response; setpath($path; $notice))
    end;

# rebuilt is the response with the redacted text cut back into the scanned strings.
# redact_text works line by line, so line N of the redacted text is line N of the text
# the hook scanned. $(...) removed that text's trailing newlines, so the redacted lines are
# padded with empty lines up to the strings' total before the cut. A string that did not
# change is not set. A different number of lines is a failed redaction.
def rebuilt($redacted):
  .tool_response as $response
  | scanned as $paths
  | [$paths[] as $path | $response | getpath($path)] as $strings
  | ($strings | join("\n") | split("\n")) as $lines
  | ($lines | until(length == 0 or .[-1] != ""; .[:-1]) | length) as $scanned_count
  | ($redacted | split("\n")) as $redacted_lines
  | (if ($redacted_lines | length) != $scanned_count then error("line count") else . end)
  | ($redacted_lines + [range($scanned_count; $lines | length) | ""]) as $padded
  | reduce range(0; $strings | length) as $i ({response: $response, line: 0};
      .line as $start
      | ($strings[$i] | split("\n") | length) as $count
      | ($padded[$start:$start + $count] | join("\n")) as $new
      | (if $new != $strings[$i] then .response |= setpath($paths[$i]; $new) else . end)
      | .line = $start + $count)
  | .response;

# reply is what the hook prints.
def reply($reason; $output):
  {
    decision: "block",
    reason: $reason,
    hookSpecificOutput: {hookEventName: "PostToolUse", updatedToolOutput: $output}
  };
