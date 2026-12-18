// Hand-written sample: template literals and concatenation.
const base = "https://api.example.com";
export const getUser = (id) => fetch(`${base}/api/users/${id}`);
export const getPost = (user, post) => axios.get(`${this.baseUrl}/api/users/${user.id}/posts/${post}`);
export const concat = (id) => axios.get("/api/v1/teams/" + id + "/members");
export const absolute = (id) => fetch(`https://api.example.com/v3/accounts/${id}/billing?expand=1`);
export const cfg = { graphqlUrl: "/graphql" };
