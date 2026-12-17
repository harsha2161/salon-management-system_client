import prisma from "@/lib/prisma";
import { compare } from "bcryptjs";
import { NextRequest, NextResponse } from "next/server";
import * as jose from "jose"
import { userLoginSchema } from "@/types/dto/userLoginRequest";
import z from "zod";

export async function POST(request : NextRequest){

    try{

        const userInput = await request.json()

        const parseBody = userLoginSchema.parse(userInput)
       
        const user = await prisma.user.findFirst(
            {
                where : {
                    email : parseBody.email
                }
            }
        )

        // check is available user in database
        if(user == null){
            return NextResponse.json({message : "user is not found"},{status : 401})
        }

        // check user blocked or not
        if(user.status != "ACTIVE"){
            return NextResponse.json({message : "your account is not active"},{status : 403}
            )
        }

    

        const isPasswordValid = await compare(parseBody.password , user.password)

        if(!isPasswordValid){
            return NextResponse.json({message : "invalid password"},{status : 401 })
        }
       
        const token = await new jose.SignJWT({
            id : user.id,
            firstName : user.firstName,
            lastName : user.lastName,
            email : user.email,
            role : user.role,
            privilages : user.privilages,
            profileImage : user.profileImage

        //admin tokens, loginloken, owner, audiance, refresh token
        }).setProtectedHeader({
                alg : "HS256"
            }).sign(new TextEncoder().encode(process.env.JWT_KEY))

            const response = NextResponse.json({
                message : "login successfull",
                role : user.role
            })

            response.cookies.set(
                {
                    name : "login-token",
                    value : token,
                    httpOnly : true, // only save to browser
                    secure : false, //recivede  with https 
                    sameSite : "lax", 
                    maxAge : 60 * 60 * 24 * 7
                }
            )
        
        // update use login timestamp
        await prisma.user.update(
            {
                where : {
                    id : user.id
                },
                data : {
                    lastLogin :  new Date()
                }
              
            }
        )
        return response

    } catch(error){

        if(error instanceof z.ZodError){
            return NextResponse.json(
                {
                    message : error.issues[0]?.message || "invalid inputs"
                },
                {
                    status : 400
                }

            )
        }

        console.error("Login error:", error)
        return NextResponse.json(
            
            {
                message : "invalid inputs",
            },
            {
                status : 500
            }
        )

    }

}