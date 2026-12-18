const Q = `query GetUser($id: ID!) { user(id: $id) { id name } }`;
const M = "mutation UpdateEmail($email: String!) { updateEmail(email: $email) { ok } }";
const I = `query IntrospectionQuery { __schema { types { name } } }`;
fetch("/graphql", { method: "POST", body: JSON.stringify({ query: Q }) });
