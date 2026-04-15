-- http-server-info.nse
-- Custom Nmap NSE Script
-- CampusPe Cybersecurity Assignment - Task 5.2
--
-- Tests HTTP ports and extracts: Server header, HTTP status code, page title.
--
-- USAGE:
--   nmap --script=./http-server-info.nse scanme.nmap.org
--   nmap -p 80,8080 --script=./http-server-info.nse <target>

local http   = require "http"
local stdnse = require "stdnse"
local string = require "string"

-- Script metadata (shown in nmap --script-help)
description = [[
Sends an HTTP GET request to the root path and extracts:
  - HTTP status code
  - Server header value
  - Page <title> text
Useful for quick reconnaissance of web servers.
]]

author  = "CampusPe Student"
license = "Same as Nmap -- See https://nmap.org/book/man-legal.html"
categories = {"discovery", "safe"}

-- Only run on HTTP and common alternate HTTP ports
portrule = function(host, port)
    return port.number == 80
        or port.number == 8080
        or port.service == "http"
        or port.service == "http-alt"
end

-- Main action: perform the HTTP request and parse the response
action = function(host, port)
    local output = stdnse.output_table()

    -- Make HTTP GET request to the root path
    local response = http.get(host, port, "/")

    if not response then
        return "ERROR: No response received from server."
    end

    -- Extract HTTP status code
    output["Status Code"] = tostring(response.status or "N/A")

    -- Extract Server header (may reveal server software + version)
    local server_header = response.header and response.header["server"]
    output["Server Header"] = server_header or "Not disclosed"

    -- Extract <title> from HTML body (case-insensitive)
    local title = nil
    if response.body then
        title = string.match(response.body, "<[tT][iI][tT][lL][eE]>(.-)<%/[tT][iI][tT][lL][eE]>")
    end
    output["Page Title"] = title or "No <title> found"

    return output
end
