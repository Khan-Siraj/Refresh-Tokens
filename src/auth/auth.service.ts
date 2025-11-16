import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
@Injectable()
export class AuthService {
    constructor(private jwtService: JwtService /*, private usersRepo: UsersRepo */) {}

  // sign payloads; secrets and expirations come from config/env
  async createAccessToken(userId: string) {
    return this.jwtService.signAsync({ sub: userId }, { secret: process.env.JWT_ACCESS_SECRET, expiresIn: '15m' });
  }

  async createRefreshToken(userId: string, tokenId: string) {
    // include a tokenId so the DB can identify and revoke specific refresh tokens
    return this.jwtService.signAsync({ sub: userId, tid: tokenId }, { secret: process.env.JWT_REFRESH_SECRET, expiresIn: '30d' });
  }

  async login(email: string, password: string) {
    const user = await this.findUserByEmail(email);
    if (!user) throw new UnauthorizedException();

    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) throw new UnauthorizedException();

    // create a refresh token record in DB (store tokenId and hashed token or store tokenId only and hash on DB)
    const tokenId = this.generateRandomId();
    await this.saveRefreshTokenToDb({ tokenId, userId: user.id, expiresAt: /*calc*/ Date.now()+30*24*3600*1000 });

    const accessToken = await this.createAccessToken(user.id);
    const refreshToken = await this.createRefreshToken(user.id, tokenId);
    return { accessToken, refreshToken };
  }

  async refresh(refreshJwtPayload: any) {
    // payload contains sub and tid
    const { sub: userId, tid: tokenId } = refreshJwtPayload;
    // Validate the tokenId exists and not revoked
    const tokenRecord = await this.findRefreshTokenRecord(tokenId);
    if (!tokenRecord || tokenRecord.revoked) throw new UnauthorizedException();

    // rotate: revoke old token record and create new token record
    tokenRecord.revoked = true;
    await this.updateTokenRecord(tokenRecord);

    const newTokenId = this.generateRandomId();
    await this.saveRefreshTokenToDb({ tokenId: newTokenId, userId, expiresAt: /*...*/ Date.now()+30*24*3600*1000 });

    const accessToken = await this.createAccessToken(userId);
    const refreshToken = await this.createRefreshToken(userId, newTokenId);

    return { accessToken, refreshToken };
  }

  // helper stubs
  generateRandomId() { return Math.random().toString(36).slice(2); }
  async findUserByEmail(email: string): Promise<any> { /*...*/ return { id: 'user123', passwordHash: await bcrypt.hash('Home@123', 10) }; }
  async saveRefreshTokenToDb(record: any): Promise<void> { /*...*/ }
  async findRefreshTokenRecord(tokenId: string): Promise<any> { /*...*/ return { tokenId, revoked: false }; }
  async updateTokenRecord(rec: any): Promise<void> { /*...*/ }
  async revokeToken(tokenId: string): Promise<void> { /*...*/ }
}
