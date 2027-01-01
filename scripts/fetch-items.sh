#!/usr/bin/env bash
set -euo pipefail

PROJECT_NUM="${1:-5}"
OWNER_RAW="${2:-@me}"

# --- Resolve @me to a real login ---
if [[ "$OWNER_RAW" == "@me" || "$OWNER_RAW" == "me" ]]; then
  OWNER=$(gh api user --jq .login)
else
  OWNER="${OWNER_RAW#@}"
fi

# --- Resolve project node ID via direct lookup ---
# Try user first; fall back to organization.
PROJECT_ID=$(
  gh api graphql -f query='
    query($login: String!, $num: Int!) {
      user(login: $login) {
        projectV2(number: $num) { id }
      }
    }' -f login="$OWNER" -F num="$PROJECT_NUM" \
    --jq '.data.user.projectV2.id' 2>/dev/null || true
)

if [[ -z "$PROJECT_ID" || "$PROJECT_ID" == "null" ]]; then
  PROJECT_ID=$(
    gh api graphql -f query='
      query($login: String!, $num: Int!) {
        organization(login: $login) {
          projectV2(number: $num) { id }
        }
      }' -f login="$OWNER" -F num="$PROJECT_NUM" \
      --jq '.data.organization.projectV2.id' 2>/dev/null || true
  )
fi

if [[ -z "$PROJECT_ID" || "$PROJECT_ID" == "null" ]]; then
  echo "Could not resolve project #$PROJECT_NUM for owner '$OWNER'." >&2
  echo "Check: project exists, token has 'project' scope (PAT), owner is correct." >&2
  exit 1
fi

# --- Fetch all items with field values, paginated ---
# Parent epics and blocked-by edges come from the native issue relations.
# The cursor variable must be named $endCursor: `gh api graphql --paginate` only
# substitutes that name, so `$cursor` silently re-fetches page 1 until the call
# times out. It looked fine until the project passed 100 items.
gh api graphql --paginate -f query='
  query($project: ID!, $endCursor: String) {
    node(id: $project) {
      ... on ProjectV2 {
        items(first: 100, after: $endCursor) {
          pageInfo { hasNextPage endCursor }
          nodes {
            id
            content {
              __typename
              ... on Issue {
                number
                title
                url
                state
                parent { number title }
                blockedBy(first: 20) { nodes { number title state } }
                assignees(first: 10) { nodes { login } }
                updatedAt
                closedAt
                closedByPullRequestsReferences(first: 10) { nodes { url } }
              }
              ... on PullRequest { number title url state }
              ... on DraftIssue { title }
            }
            fieldValues(first: 30) {
              nodes {
                ... on ProjectV2ItemFieldTextValue {
                  text
                  field { ... on ProjectV2FieldCommon { name } }
                }
                ... on ProjectV2ItemFieldSingleSelectValue {
                  name
                  field { ... on ProjectV2FieldCommon { name } }
                }
                ... on ProjectV2ItemFieldMilestoneValue {
                  milestone { title }
                  field { ... on ProjectV2FieldCommon { name } }
                }
              }
            }
          }
        }
      }
    }
  }' -f project="$PROJECT_ID" \
  | jq -s '
    [.[].data.node.items.nodes[]
     | {
         id: .id,
         type: .content.__typename,
         title: (.content.title // ""),
         number: (.content.number // null),
         url: (.content.url // null),
         state: (.content.state // null),
         epic: (.content.parent.title // null),
         blockedby: ([.content.blockedBy.nodes[]?.title] | join("; ")),
         blockedbyopen: ([.content.blockedBy.nodes[]? | select(.state != "CLOSED") | .title] | join("; ")),
         assignees: ([.content.assignees.nodes[]?.login] | join("; ")),
         date: (.content.closedAt // .content.updatedAt // ""),
         artifact: ([.content.closedByPullRequestsReferences.nodes[]?.url] | join("; ")),
         fields: (
           .fieldValues.nodes
           | map(select(.field?.name != null) | {
               key: (.field.name | ascii_downcase | gsub("[^a-z0-9]"; "")),
               value: (.text // .name // .milestone.title // "")
             })
           | from_entries
         )
       }
     | . + .fields
     | del(.fields)]
  '
