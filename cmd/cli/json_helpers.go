package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

func readFlagOrStdin(flagVal string) []byte {
	if flagVal != "" {
		return []byte(flagVal)
	}
	b, _ := io.ReadAll(os.Stdin)
	return b
}

func printJSON(v any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func printJSONIndent(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Println(string(b))
}

func printJSONAndExit(v any, ok bool) {
	printJSONIndent(v)
	if !ok {
		exitFunc(1)
	}
}

func printJSONFail(v any) {
	printJSON(v)
	exitFunc(1)
}

func printErrorJSON(msg string) {
	printJSONFail(map[string]any{"success": false, "error": msg})
}

func printErrOnlyJSON(msg string) {
	printJSONFail(map[string]any{"error": msg})
}
