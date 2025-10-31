import { PrismaClient } from '../generated/prisma/index.js'; //don't fprgpt the .js

const globalForPrisma = globalThis;

export const db = globalForPrisma.prisma || new PrismaClient();

if (process.env.NODE_ENV !== 'production') globalForPrisma.prisma = db;