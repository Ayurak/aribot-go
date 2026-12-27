package aribot_test

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	aribot "github.com/Ayurak/aribot-go"
)

// The examples below have no Output comment, so go test compiles them and never runs them:
// they make no network calls.

func Example() {
	// Reads ARIBOT_API_KEY (or ARIBOT_TOKEN) from the environment.
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	me, err := client.Me(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(client) // the credential's kind and source, never its value
	fmt.Println(me["email"])
}

func ExampleNew() {
	client, err := aribot.New(
		aribot.WithAPIKey(os.Getenv("MY_ARIBOT_KEY")),
		aribot.WithBaseURL("https://aribot.ayurak.com"),
		aribot.WithTimeout(30*time.Second),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(client.CredentialSource())
}

func ExampleGatesService_Decide() {
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	decision, err := client.Gates.Decide(context.Background(), aribot.GateDecideRequest{
		GateConfigID: 12,
		Gate:         "pull_request",
		HeadSHA:      "3f2c1e9a",
		Files: []aribot.ChangedFile{
			{Path: "api/payments.go", ChangedLines: [][2]int{{40, 72}}},
		},
	})
	if err != nil {
		log.Fatal(err) // no decision: do not merge
	}
	fmt.Println(decision.Outcome, decision.Reasons)
	if !decision.Passed() {
		os.Exit(1)
	}
}

func ExampleGatewayService_Decide() {
	// The agent's own key comes from ARIBOT_AGENT_KEY (or aribot.WithAgentKey).
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	mayCall := func(ctx context.Context, tool, resource string, args any) bool {
		answer, err := client.Gateway.Decide(ctx, aribot.AgentDecideRequest{Tool: tool, Resource: resource, Args: args})
		if err != nil {
			return false // fail closed: no decision means no action
		}
		return answer.Allowed
	}
	if mayCall(context.Background(), "crm.read_contact", "contact:4711", map[string]any{"fields": []string{"email"}}) {
		fmt.Println("allowed")
	}
}

func ExampleAPIError() {
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	_, err = client.ThreatModeling.Get(context.Background(), "42")
	var apiErr *aribot.APIError
	switch {
	case errors.Is(err, aribot.ErrNotFound):
		fmt.Println("no such diagram")
	case errors.Is(err, aribot.ErrLicenseRequired):
		fmt.Println("ask your company admin to enable this feature")
	case errors.Is(err, aribot.ErrRateLimited) && errors.As(err, &apiErr):
		fmt.Println("retry after", apiErr.RetryAfter)
	case errors.As(err, &apiErr):
		fmt.Println(apiErr.StatusCode, apiErr.Code, apiErr.Message)
	case err != nil:
		fmt.Println("no response:", err)
	}
}

func ExampleWithIdempotencyKey() {
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	// The connector honours Idempotency-Key, so this write may be retried safely.
	job, err := client.Connector.CreateScan(context.Background(),
		aribot.ConnectorScanRequest{DiagramID: "42", ScanType: "platform"},
		aribot.WithIdempotencyKey("scan-42-2026-11-23"),
	)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(job)
}

func ExampleCodeReviewService_UploadFiles() {
	client, err := aribot.New()
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	scan, err := client.CodeReview.CreateScan(ctx, aribot.CreateCodeScanRequest{DiagramID: "42"})
	if err != nil {
		log.Fatal(err)
	}
	id := fmt.Sprint(scan["id"])
	f, err := os.Open("main.go")
	if err != nil {
		log.Fatal(err)
	}
	defer f.Close()
	if _, err := client.CodeReview.UploadFiles(ctx, id, []aribot.UploadFile{{Name: "main.go", Content: f}}); err != nil {
		log.Fatal(err)
	}
	if _, err := client.CodeReview.StartScan(ctx, id); err != nil {
		log.Fatal(err)
	}
}
