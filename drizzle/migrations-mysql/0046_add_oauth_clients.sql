-- Sign-in for MCP clients (OAuth 2.1, src/lib/oauth); see the SQLite twin 0122.
CREATE TABLE `oauth_clients` (
	`id` varchar(191) NOT NULL,
	`name` longtext NOT NULL,
	`redirect_uris` longtext NOT NULL,
	`created_at` bigint NOT NULL,
	`last_used_at` bigint,
	CONSTRAINT `oauth_clients_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
CREATE INDEX `oauth_clients_created_idx` ON `oauth_clients` (`created_at`);
--> statement-breakpoint
CREATE TABLE `oauth_authorization_codes` (
	`id` varchar(191) NOT NULL,
	`client_id` varchar(191) NOT NULL,
	`user_id` varchar(191) NOT NULL,
	`redirect_uri` longtext NOT NULL,
	`code_challenge` longtext NOT NULL,
	`scopes` longtext NOT NULL,
	`mailbox_ids` longtext NOT NULL,
	`resource` longtext,
	`can_approve_own_sends` boolean DEFAULT false NOT NULL,
	`expires_at` bigint NOT NULL,
	`created_at` bigint NOT NULL,
	CONSTRAINT `oauth_authorization_codes_id` PRIMARY KEY(`id`)
);
--> statement-breakpoint
ALTER TABLE `oauth_authorization_codes` ADD CONSTRAINT `oauth_authorization_codes_client_id_oauth_clients_id_fk` FOREIGN KEY (`client_id`) REFERENCES `oauth_clients`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
ALTER TABLE `oauth_authorization_codes` ADD CONSTRAINT `oauth_authorization_codes_user_id_users_id_fk` FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE cascade ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX `oauth_authorization_codes_client_idx` ON `oauth_authorization_codes` (`client_id`);
--> statement-breakpoint
CREATE INDEX `oauth_authorization_codes_user_idx` ON `oauth_authorization_codes` (`user_id`);
--> statement-breakpoint
CREATE INDEX `oauth_authorization_codes_expires_idx` ON `oauth_authorization_codes` (`expires_at`);
