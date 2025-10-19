using System;
using System.Threading.Tasks;
using System.Security.Cryptography.X509Certificates;
using Azure.Identity;
using Azure.Core;
using Microsoft.TeamFoundation.Build.WebApi;
using Microsoft.VisualStudio.Services.Common;
using Microsoft.VisualStudio.Services.WebApi;
using System;
using System.Collections.Generic;
using System.Threading.Tasks;
using Microsoft.Identity.Client;
using System.Text;
using System.Text.Json;
using System.Linq;

namespace ConsoleApp1
{
    internal class Program
    {
        private static void LogTokenDetails(string accessToken)
        {
            try
            {
                // JWT tokens have 3 parts separated by dots: header.payload.signature
                var parts = accessToken.Split('.');
                if (parts.Length != 3)
                {
                    Console.WriteLine("Token is not a valid JWT format (expected 3 parts separated by dots)");
                    return;
                }

                // Decode the payload (second part)
                var payload = parts[1];

                // Convert from URL-safe Base64 to standard Base64
                payload = payload.Replace('-', '+').Replace('_', '/');
                // Add padding if needed for Base64 decoding
                switch (payload.Length % 4)
                {
                    case 2: payload += "=="; break;
                    case 3: payload += "="; break;
                    case 1: payload += "="; break;
                }

                var jsonBytes = Convert.FromBase64String(payload);
                var jsonString = Encoding.UTF8.GetString(jsonBytes);

                Console.WriteLine("=== ACCESS TOKEN ANALYSIS ===");
                Console.WriteLine($"Raw JWT Payload JSON: {jsonString}");

                // Parse the JSON to extract claims
                var document = JsonDocument.Parse(jsonString);
                var root = document.RootElement;

                // Extract common JWT claims
                if (root.TryGetProperty("iss", out var issuer))
                    Console.WriteLine($"Token Issuer: {issuer.GetString()}");

                if (root.TryGetProperty("aud", out var audience))
                {
                    if (audience.ValueKind == JsonValueKind.Array)
                    {
                        var audiences = audience.EnumerateArray().Select(a => a.GetString()).ToArray();
                        Console.WriteLine($"Token Audience: {string.Join(", ", audiences)}");
                    }
                    else
                    {
                        Console.WriteLine($"Token Audience: {audience.GetString()}");
                    }
                }

                if (root.TryGetProperty("exp", out var exp))
                {
                    var expTime = DateTimeOffset.FromUnixTimeSeconds(exp.GetInt64());
                    Console.WriteLine($"Token Expires: {expTime:yyyy-MM-dd HH:mm:ss} UTC");
                }

                if (root.TryGetProperty("iat", out var iat))
                {
                    var iatTime = DateTimeOffset.FromUnixTimeSeconds(iat.GetInt64());
                    Console.WriteLine($"Token Issued At: {iatTime:yyyy-MM-dd HH:mm:ss} UTC");
                }

                // Extract scopes - check both 'scp' and 'scope' claims
                if (root.TryGetProperty("scp", out var scp))
                {
                    Console.WriteLine($"Token Scopes (scp): {scp.GetString()}");
                }
                else if (root.TryGetProperty("scope", out var scope))
                {
                    Console.WriteLine($"Token Scopes (scope): {scope.GetString()}");
                }
                else
                {
                    Console.WriteLine("No scope claims found in token");
                }

                // Extract tenant information
                if (root.TryGetProperty("tid", out var tenant))
                    Console.WriteLine($"Token Tenant ID: {tenant.GetString()}");

                // Extract application ID
                if (root.TryGetProperty("appid", out var appId))
                    Console.WriteLine($"Application ID (appid): {appId.GetString()}");
                else if (root.TryGetProperty("azp", out var azp))
                    Console.WriteLine($"Application ID (azp): {azp.GetString()}");

                // Extract roles/permissions
                if (root.TryGetProperty("roles", out var roles))
                {
                    if (roles.ValueKind == JsonValueKind.Array)
                    {
                        var roleList = roles.EnumerateArray().Select(r => r.GetString()).ToArray();
                        Console.WriteLine($"Token Roles: {string.Join(", ", roleList)}");
                    }
                    else
                    {
                        Console.WriteLine($"Token Roles: {roles.GetString()}");
                    }
                }
                else
                {
                    Console.WriteLine("No roles found in token");
                }

                // Extract subject/user information
                if (root.TryGetProperty("sub", out var sub))
                    Console.WriteLine($"Subject: {sub.GetString()}");

                // Extract object ID
                if (root.TryGetProperty("oid", out var oid))
                    Console.WriteLine($"Object ID: {oid.GetString()}");

                // Log all claims for debugging
                Console.WriteLine("=== ALL TOKEN CLAIMS ===");
                foreach (var property in root.EnumerateObject().OrderBy(p => p.Name))
                {
                    string value = null;
                    switch (property.Value.ValueKind)
                    {
                        case JsonValueKind.String:
                            value = property.Value.GetString();
                            break;
                        case JsonValueKind.Number:
                            value = property.Value.GetRawText();
                            break;
                        case JsonValueKind.True:
                            value = "true";
                            break;
                        case JsonValueKind.False:
                            value = "false";
                            break;
                        case JsonValueKind.Array:
                            value = "[" + string.Join(", ", property.Value.EnumerateArray().Select(v => v.GetString() ?? v.GetRawText())) + "]";
                            break;
                        default:
                            value = property.Value.GetRawText();
                            break;
                    }
                    Console.WriteLine($"  {property.Name}: {value}");
                }
                Console.WriteLine("=== END TOKEN ANALYSIS ===");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"Failed to decode access token: {ex.Message}");
                Console.WriteLine($"Exception details: {ex}");
            }
        }
        static void Main(string[] args)
        {
            Console.WriteLine("Azure DevOps Authentication");
            Console.WriteLine("Choose authentication method:");
            Console.WriteLine("1. Service Principal (Client Secret)");
            Console.WriteLine("2. Service Principal (Certificate)");
            Console.WriteLine("3. Interactive User Login");
            Console.Write("Enter 1, 2 or 3: ");
            string choice = Console.ReadLine();

            string accessToken = null;
            string scope = "499b84ac-1321-427f-aa17-267ca6975798/.default"; // Azure DevOps resource ID

            if (choice == "1")
            {
                Console.Write("Enter Tenant ID: ");
                string tenantId = Console.ReadLine();
                Console.Write("Enter Client (Application) ID: ");
                string clientId = Console.ReadLine();
                Console.Write("Enter Client Secret: ");
                string clientSecret = Console.ReadLine();
                var credential = new ClientSecretCredential(tenantId, clientId, clientSecret);
                var token = credential.GetToken(new TokenRequestContext(new[] { scope }));
                accessToken = token.Token;
            }
            else if (choice == "2")
            {
                Console.Write("Enter Tenant ID: ");
                string tenantId = Console.ReadLine();
                Console.Write("Enter Client (Application) ID: ");
                string clientId = Console.ReadLine();
                Console.Write("Enter path to PFX certificate file: ");
                string certPath = Console.ReadLine();
                Console.Write("Enter certificate password (if any, else press Enter): ");
                string certPassword = Console.ReadLine();
                var cert = new X509Certificate2(certPath, certPassword);
                var credential = new ClientCertificateCredential(tenantId, clientId, cert);
                var token = credential.GetToken(new TokenRequestContext(new[] { scope }));
                accessToken = token.Token;
            }
            else if (choice == "3")
            {
                Console.Write("Enter Tenant ID: ");
                string tenantId = Console.ReadLine();
                var credential = new InteractiveBrowserCredential(new InteractiveBrowserCredentialOptions
                {
                    TenantId = tenantId
                });
                var token = credential.GetToken(new TokenRequestContext(new[] { scope }));
                accessToken = token.Token;
            }
            else
            {
                Console.WriteLine("Invalid choice. Exiting.");
                return;
            }

            Console.WriteLine("Access Token acquired. Triggering pipeline...");
            TriggerPipelineWithSdkAsync(accessToken).GetAwaiter().GetResult();
            Console.WriteLine("Decoding access Token ...");
            LogTokenDetails(accessToken);
        }

        static async Task TriggerPipelineWithSdkAsync(string accessToken)
        {
            var orgUrl = new Uri("https://dev.azure.com/msazure");
            // Use VssBasicCredential with a dummy username and the access token as the password
            var connection = new VssConnection(orgUrl, new VssBasicCredential(string.Empty, accessToken));
            var buildClient = connection.GetClient<BuildHttpClient>();
            int definitionId = 420685;
            string project = "AzureContainerRegistry";
            var build = await buildClient.QueueBuildAsync(new Build { Definition = new DefinitionReference { Id = definitionId } }, project);
            Console.WriteLine($"Triggered build: {build.Id}, status: {build.Status}");
        }
    }
}
