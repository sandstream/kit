### Added

- **`kit check` warns when a customer can write their own plan.** On a Supabase project, a policy that
  lets signed-in users update a table with a column such as `subscription_plan` or `credits` gets a
  warning with the table, the columns and the policy's place. Row level security limits rows, not
  columns, so such a policy can give a paid plan away. Column grants, `BEFORE` triggers and policies for
  the service role or a superadmin are understood.
